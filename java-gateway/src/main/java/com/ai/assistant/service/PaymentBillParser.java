package com.ai.assistant.service;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.ResolverStyle;
import java.util.*;

/** Parses provider bill evidence without performing HTTP, database, or payment operations. */
final class PaymentBillParser {
  private PaymentBillParser() {}

  private static final DateTimeFormatter TIME =
      DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss").withResolverStyle(ResolverStyle.STRICT);
  private static final Set<String> HEADERS =
      Set.of(
          "交易时间", "公众账号ID", "商户号", "特约商户号", "设备号", "微信订单号", "商户订单号", "用户标识", "交易类型", "交易状态", "付款银行",
          "货币种类", "应结订单金额", "代金券金额", "微信退款单号", "商户退款单号", "退款金额", "充值券退款金额", "退款类型", "退款状态", "商品名称",
          "商户数据包", "手续费", "费率", "订单金额", "申请退款金额", "费率备注");
  private static final Set<String> REQUIRED_HEADERS =
      Set.of(
          "交易时间", "公众账号ID", "商户号", "特约商户号", "微信订单号", "商户订单号", "交易状态", "货币种类", "应结订单金额", "微信退款单号",
          "商户退款单号", "退款金额", "充值券退款金额", "退款状态", "手续费", "订单金额", "申请退款金额");
  private static final List<String> SUMMARY =
      List.of("总交易单数", "应结订单总金额", "退款总金额", "充值券退款总金额", "手续费总金额", "订单总金额", "申请退款总金额");

  record BillRow(
      LocalDateTime time,
      String mchId,
      String subMchId,
      String appId,
      String kind,
      String tradeNo,
      String transactionId,
      String refundNo,
      String providerRefundId,
      String refundStatus,
      long settlement,
      long refundSettlement,
      long voucherRefund,
      long fee,
      long orderAmount,
      long refundAmount) {
    String resource() {
      return "REFUND".equals(kind) ? refundNo : tradeNo;
    }
  }

  record Bill(List<BillRow> rows, long feeAmount) {}

  static void verifyHash(byte[] content, String hashType, String expected) {
    // The provider's signed bill metadata specifies SHA1 for download consistency, not identity.
    // The unsigned download must still match it; local audit fingerprints use SHA-256.
    // https://pay.wechatpay.cn/doc/v3/partner/4013080597
    String algorithm =
        switch (Objects.toString(hashType, "")) {
          case "SHA1" -> "SHA-1";
          case "SHA256" -> "SHA-256";
          default -> throw new IllegalArgumentException("不支持的渠道账单摘要算法");
        };
    if (expected == null || !digest(content, algorithm).equalsIgnoreCase(expected))
      throw new IllegalArgumentException("渠道账单摘要不符");
  }

  static String digest(byte[] content, String algorithm) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance(algorithm).digest(content));
    } catch (NoSuchAlgorithmException error) {
      throw new IllegalStateException(error);
    }
  }

  static long fen(String value, boolean signed) {
    if (value == null
        || !value.matches(signed ? "-?[0-9]+(?:\\.[0-9]{1,2})?" : "[0-9]+(?:\\.[0-9]{1,2})?"))
      throw new IllegalArgumentException("账单金额格式无效");
    return new BigDecimal(value).movePointRight(2).longValueExact();
  }

  static Bill parse(byte[] bytes, LocalDate date, String mchId, String subMchId) {
    if (bytes.length > 20 * 1024 * 1024) throw new IllegalArgumentException("账单过大");
    final String text;
    try {
      text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
    } catch (CharacterCodingException error) {
      throw new IllegalArgumentException("账单不是合法UTF-8", error);
    }
    var csv = csv(text);
    if (csv.size() < 3) throw new IllegalArgumentException("账单缺少表头或汇总");
    var headers = csv.getFirst();
    if (new HashSet<>(headers).size() != headers.size()
        || !HEADERS.containsAll(headers)
        || !headers.containsAll(REQUIRED_HEADERS))
      throw new IllegalArgumentException("不支持或不完整的交易账单表头");
    var indices = new HashMap<String, Integer>();
    for (int i = 0; i < headers.size(); i++) indices.put(headers.get(i), i);
    var rows = new ArrayList<BillRow>();
    long settlement = 0, refundSettlement = 0, voucherRefund = 0, fees = 0, order = 0, refund = 0;
    int summaryIndex = -1;
    for (int i = 1; i < csv.size(); i++) {
      var values = csv.get(i);
      if (SUMMARY.equals(values)) {
        summaryIndex = i;
        break;
      }
      if (values.size() != headers.size()) throw new IllegalArgumentException("交易账单字段数量不符");
      var row = new HashMap<String, String>();
      for (var entry : indices.entrySet()) row.put(entry.getKey(), values.get(entry.getValue()));
      LocalDateTime time = LocalDateTime.parse(row.get("交易时间"), TIME);
      if (!time.toLocalDate().equals(date)
          || !mchId.equals(row.get("商户号"))
          || !subMchId.equals(row.get("特约商户号"))
          || !"CNY".equals(row.get("货币种类"))) throw new IllegalArgumentException("账单日期、商户或币种不符");
      String kind = row.get("交易状态");
      if (!Set.of("SUCCESS", "REFUND", "REVOKED").contains(kind))
        throw new IllegalArgumentException("未知账单交易状态");
      String tradeNo = identifier(row.get("商户订单号"));
      String refundNo = "REFUND".equals(kind) ? identifier(row.get("商户退款单号")) : "";
      String refundStatus = row.get("退款状态");
      if ("REFUND".equals(kind)
          && !Set.of("SUCCESS", "PROCESSING", "FAIL", "CHANGE").contains(refundStatus))
        throw new IllegalArgumentException("未知账单退款状态");
      var item =
          new BillRow(
              time,
              mchId,
              subMchId,
              row.get("公众账号ID"),
              kind,
              tradeNo,
              identifier(row.get("微信订单号")),
              refundNo,
              row.get("微信退款单号"),
              refundStatus,
              fen(row.get("应结订单金额"), false),
              fen(row.get("退款金额"), false),
              fen(row.get("充值券退款金额"), false),
              fen(row.get("手续费"), true),
              fen(row.get("订单金额"), false),
              fen(row.get("申请退款金额"), false));
      if (("SUCCESS".equals(kind) && (item.fee() < 0 || item.refundAmount() != 0))
          || ("REFUND".equals(kind) && (item.fee() > 0 || item.orderAmount() != 0)))
        throw new IllegalArgumentException("账单支付与退款金额方向不符");
      rows.add(item);
      settlement = Math.addExact(settlement, item.settlement());
      refundSettlement = Math.addExact(refundSettlement, item.refundSettlement());
      voucherRefund = Math.addExact(voucherRefund, item.voucherRefund());
      fees = Math.addExact(fees, item.fee());
      order = Math.addExact(order, item.orderAmount());
      refund = Math.addExact(refund, item.refundAmount());
    }
    if (summaryIndex != csv.size() - 2) throw new IllegalArgumentException("账单汇总缺失或位置无效");
    var totals = csv.getLast();
    if (totals.size() != SUMMARY.size() || !totals.getFirst().matches("[0-9]+"))
      throw new IllegalArgumentException("账单汇总格式无效");
    long[] expected = {settlement, refundSettlement, voucherRefund, fees, order, refund};
    if (Long.parseLong(totals.getFirst()) != rows.size())
      throw new IllegalArgumentException("账单总笔数不符");
    for (int i = 0; i < expected.length; i++)
      if (fen(totals.get(i + 1), i == 3) != expected[i])
        throw new IllegalArgumentException("账单汇总金额不符");
    return new Bill(List.copyOf(rows), fees);
  }

  private static String identifier(String value) {
    if (value == null || !value.matches("[A-Za-z0-9_-]{1,64}"))
      throw new IllegalArgumentException("账单交易标识无效");
    return value;
  }

  static List<List<String>> csv(String value) {
    if (value.startsWith("\uFEFF")) value = value.substring(1);
    var rows = new ArrayList<List<String>>();
    var row = new ArrayList<String>();
    var cell = new StringBuilder();
    boolean quoted = false, closedQuote = false;
    for (int i = 0; i < value.length(); i++) {
      char c = value.charAt(i);
      if (quoted) {
        if (c == '"') {
          if (i + 1 < value.length() && value.charAt(i + 1) == '"') {
            cell.append('"');
            i++;
          } else {
            quoted = false;
            closedQuote = true;
          }
        } else cell.append(c);
      } else if (c == '"' && !closedQuote && (cell.isEmpty() || cell.toString().equals("`")))
        quoted = true;
      else if (c == ',' || c == '\r' || c == '\n') {
        row.add(cleanCell(cell));
        cell.setLength(0);
        closedQuote = false;
        if (c != ',') {
          if (row.size() > 1 || !row.getFirst().isEmpty()) rows.add(List.copyOf(row));
          row.clear();
          if (c == '\r' && i + 1 < value.length() && value.charAt(i + 1) == '\n') i++;
        }
      } else {
        if (closedQuote || c == '"') throw new IllegalArgumentException("CSV引号格式无效");
        cell.append(c);
      }
    }
    if (quoted) throw new IllegalArgumentException("CSV引号未闭合");
    if (!cell.isEmpty() || !row.isEmpty()) {
      row.add(cleanCell(cell));
      rows.add(List.copyOf(row));
    }
    return rows;
  }

  private static String cleanCell(StringBuilder cell) {
    String value = cell.toString();
    return value.startsWith("`") ? value.substring(1) : value;
  }
}
