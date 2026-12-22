package com.ai.assistant.service;

import com.ai.assistant.config.BackgroundTask;
import com.ai.assistant.service.PaymentBillParser.Bill;
import com.wechat.pay.java.core.exception.ServiceException;
import jakarta.annotation.PreDestroy;
import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/** A bill is reconciliation evidence; it never directly settles an order or refund. */
@Service
public class PaymentReconciliationService {
  private static final Logger LOG = LoggerFactory.getLogger(PaymentReconciliationService.class);
  private final JdbcTemplate db;
  private final PaymentProvider provider;
  private final PaymentSettings settings;
  private final TransactionTemplate tx;
  private final ExecutorService worker =
      Executors.newSingleThreadExecutor(
          r -> {
            var thread = new Thread(r, "payment-reconciliation");
            thread.setDaemon(true);
            return thread;
          });
  private final AtomicBoolean scheduled = new AtomicBoolean();

  public PaymentReconciliationService(
      JdbcTemplate db, PaymentProvider provider, PaymentSettings settings, TransactionTemplate tx) {
    this.db = db;
    this.provider = provider;
    this.settings = settings;
    this.tx = tx;
  }

  private record Difference(String resource, String kind, String detail) {}

  @Scheduled(cron = "0 30 10 * * *", zone = "Asia/Shanghai")
  public void yesterday() {
    if (!settings.real() || worker.isShutdown() || !scheduled.compareAndSet(false, true)) return;
    worker.execute(
        () -> {
          try {
            LocalDate date = BusinessTime.now().toLocalDate().minusDays(1);
            BackgroundTask.run("reconciliation-" + date, () -> reconcile(date));
          } catch (RuntimeException error) {
            LOG.warn("Scheduled payment reconciliation could not start");
          } finally {
            scheduled.set(false);
          }
        });
  }

  @PreDestroy
  public void stop() {
    worker.shutdownNow();
  }

  public Map<String, Object> reconcile(LocalDate date) {
    if (!settings.real())
      throw new BusinessException(HttpStatus.SERVICE_UNAVAILABLE, "PAYMENT_UNAVAILABLE", "真实支付未启用");
    LocalDate today = BusinessTime.now().toLocalDate();
    if (date == null || !date.isBefore(today) || date.isBefore(today.minusMonths(3)))
      throw new IllegalArgumentException("对账日期须为过去三个月内已结束的一天");
    var merchants =
        db
            .queryForList(
                "SELECT sub_mch_id FROM merchant_payment_binding UNION SELECT DISTINCT sub_mch_id"
                    + " FROM provider_payment_part",
                String.class)
            .stream()
            .filter(value -> !value.isBlank())
            .toList();
    var results = new ArrayList<Map<String, Object>>();
    boolean passed = true;
    for (String merchant : merchants) {
      db.update(
          "INSERT INTO payment_reconciliation(bill_date,sub_mch_id,status) VALUES(?,?,'RUNNING')"
              + " ON DUPLICATE KEY UPDATE status='RUNNING',last_error=NULL",
          date,
          merchant);
      long batch =
          db.queryForObject(
              "SELECT id FROM payment_reconciliation WHERE bill_date=? AND sub_mch_id=?",
              Long.class,
              date,
              merchant);
      try {
        byte[] content;
        try {
          var request =
              provider.request(
                  "GET",
                  "/v3/bill/tradebill?bill_date=" + date + "&bill_type=ALL&sub_mchid=" + merchant,
                  null);
          content = provider.download(request.getString("download_url"));
          PaymentBillParser.verifyHash(content, request.getString("hash_type"), request.getString("hash_value"));
        } catch (ServiceException error) {
          // The provider explicitly distinguishes a day with no bill from one still generating.
          if (!"NO_STATEMENT_EXIST".equals(error.getErrorCode())) throw error;
          content = null;
        }
        Bill bill =
            content == null
                ? new Bill(List.of(), 0)
                : PaymentBillParser.parse(content, date, settings.mchId, merchant);
        String checksum = content == null ? null : PaymentBillParser.digest(content, "SHA-256");
        var outcome = tx.execute(ignored -> compareAndSave(batch, date, merchant, bill, checksum));
        results.add(outcome);
        passed &= "MATCHED".equals(outcome.get("status"));
      } catch (RuntimeException error) {
        db.update(
            "UPDATE payment_reconciliation SET status='ERROR',last_error='RECONCILIATION_FAILED'"
                + " WHERE id=?",
            batch);
        LOG.warn("Payment reconciliation failed for batch {}", batch);
        results.add(Map.of("id", batch, "status", "ERROR", "errorCode", "RECONCILIATION_FAILED"));
        passed = false;
      }
    }
    return Map.of("date", date, "passed", passed, "batches", results);
  }

  private Map<String, Object> compareAndSave(
      long batch, LocalDate date, String merchant, Bill bill, String checksum) {
    db.queryForObject(
        "SELECT id FROM payment_reconciliation WHERE id=? FOR UPDATE", Long.class, batch);
    var payments =
        db.queryForList(
            "SELECT p.*,h.mode FROM provider_payment_part p JOIN provider_payment h ON"
                + " h.id=p.payment_id WHERE p.sub_mch_id=? AND h.mode='WECHAT_PARTNER'",
            merchant);
    var refunds =
        db.queryForList(
            "SELECT r.*,p.out_trade_no,p.sub_mch_id,p.transaction_id FROM provider_refund r JOIN"
                + " provider_payment_part p ON p.order_id=r.order_id WHERE p.sub_mch_id=? AND"
                + " r.amount>0",
            merchant);
    var byTrade = new HashMap<String, Map<String, Object>>();
    for (var payment : payments) byTrade.put((String) payment.get("out_trade_no"), payment);
    var byRefund = new HashMap<String, Map<String, Object>>();
    for (var refund : refunds) byRefund.put((String) refund.get("id"), refund);
    var seenPayments = new HashSet<String>();
    var seenRefunds = new HashSet<String>();
    var differences = new ArrayList<Difference>();
    for (var row : bill.rows()) {
      if ("SUCCESS".equals(row.kind())) {
        if (!seenPayments.add(row.tradeNo())) throw new IllegalArgumentException("账单支付记录重复");
        var local = byTrade.get(row.tradeNo());
        if (local == null) add(differences, row.resource(), "CHANNEL_PAYMENT_ONLY", "渠道账单支付缺少本地子单");
        else {
          if (number(local, "amount") != row.orderAmount())
            add(
                differences,
                row.resource(),
                "PAYMENT_AMOUNT",
                "金额分：本地=" + number(local, "amount") + ",渠道=" + row.orderAmount());
          if (!"PAID".equals(local.get("status")))
            add(differences, row.resource(), "PAYMENT_STATE", "渠道支付成功，本地尚未确认成功；须查单");
          if (!Objects.equals(local.get("transaction_id"), row.transactionId()))
            add(differences, row.resource(), "PAYMENT_IDENTITY", "渠道交易号与本地记录不同");
          if (!sameDay(local.get("paid_at"), date))
            add(differences, row.resource(), "PAYMENT_DATE", "渠道支付日期与本地确认日期不同");
        }
      } else if ("REFUND".equals(row.kind())) {
        if (!seenRefunds.add(row.refundNo())) throw new IllegalArgumentException("账单退款记录重复");
        var local = byRefund.get(row.refundNo());
        if (local == null) add(differences, row.resource(), "CHANNEL_REFUND_ONLY", "渠道退款申请缺少本地退款单");
        else {
          if (number(local, "amount") != row.refundAmount())
            add(
                differences,
                row.resource(),
                "REFUND_AMOUNT",
                "申请退款分：本地=" + number(local, "amount") + ",渠道=" + row.refundAmount());
          if (!Objects.equals(local.get("out_trade_no"), row.tradeNo()))
            add(differences, row.resource(), "REFUND_PAYMENT", "退款对应渠道支付子单不符");
          if (local.get("provider_refund_id") != null
              && !Objects.equals(local.get("provider_refund_id"), row.providerRefundId()))
            add(differences, row.resource(), "REFUND_IDENTITY", "渠道退款单号不符");
          // An ALL bill preserves refund-request-time state. PROCESSING cannot override a later
          // success.
          if ("SUCCESS".equals(row.refundStatus()) && !"SUCCESS".equals(local.get("status")))
            add(differences, row.resource(), "REFUND_STATE", "账单退款成功而本地未确认，须查询当前退款状态");
          if (!sameDay(local.get("accepted_at"), date))
            add(differences, row.resource(), "REFUND_DATE", "渠道退款受理日期与本地记录不同");
        }
      } else add(differences, row.resource(), "UNSUPPORTED_REVOKED", "出现本项目未发起的撤销交易，需核对渠道账单");
      var fees =
          db.queryForList(
              "SELECT fee_amount FROM payment_provider_fee WHERE bill_date=? AND sub_mch_id=? AND"
                  + " resource_id=? AND kind=?",
              date,
              merchant,
              row.resource(),
              row.kind());
      if (!fees.isEmpty() && number(fees.getFirst(), "fee_amount") != row.fee())
        add(
            differences,
            row.resource(),
            "FEE_CHANGED",
            "手续费分：原导入=" + number(fees.getFirst(), "fee_amount") + ",新账单=" + row.fee());
      db.update(
          "INSERT IGNORE INTO"
              + " payment_provider_fee(bill_date,sub_mch_id,resource_id,kind,fee_amount,batch_id)"
              + " VALUES(?,?,?,?,?,?)",
          date,
          merchant,
          row.resource(),
          row.kind(),
          row.fee(),
          batch);
    }
    for (var local : payments) {
      if (number(local, "amount") <= 0 || !"PAID".equals(local.get("status"))) continue;
      if (local.get("paid_at") == null)
        add(
            differences,
            (String) local.get("out_trade_no"),
            "MISSING_PAYMENT_DATE",
            "本地支付成功缺少渠道业务时间，无法确认所属日账");
      else if (sameDay(local.get("paid_at"), date)
          && !seenPayments.contains(local.get("out_trade_no")))
        add(
            differences,
            (String) local.get("out_trade_no"),
            "LOCAL_PAYMENT_ONLY",
            "本地已支付子单缺少当日渠道账单记录");
    }
    for (var local : refunds) {
      if (Set.of("SUCCESS", "PROCESSING").contains(local.get("status"))
          && local.get("accepted_at") == null)
        add(differences, (String) local.get("id"), "MISSING_REFUND_DATE", "本地渠道退款缺少受理时间，无法确认所属日账");
      else if (sameDay(local.get("accepted_at"), date) && !seenRefunds.contains(local.get("id")))
        add(differences, (String) local.get("id"), "LOCAL_REFUND_ONLY", "本地已受理退款缺少当日渠道申请记录");
    }
    // Keep the history of old differences; only a fresh matching comparison may close them.
    db.update(
        "UPDATE payment_reconciliation_difference SET"
            + " resolution='重核已无此差异',resolved_by='SYSTEM_RECONCILIATION',resolved_at=NOW() WHERE"
            + " batch_id=? AND resolution IS NULL",
        batch);
    for (var difference : differences)
      db.update(
          "INSERT INTO payment_reconciliation_difference(batch_id,resource_id,kind,detail)"
              + " VALUES(?,?,?,?) ON DUPLICATE KEY UPDATE resolution=IF(detail<>VALUES(detail) OR"
              + " resolved_by='SYSTEM_RECONCILIATION',NULL,resolution),"
              + " resolved_at=IF(detail<>VALUES(detail) OR"
              + " resolved_by='SYSTEM_RECONCILIATION',NULL,resolved_at),"
              + " resolved_by=IF(detail<>VALUES(detail) OR"
              + " resolved_by='SYSTEM_RECONCILIATION',NULL,resolved_by),detail=VALUES(detail)",
          batch,
          difference.resource(),
          difference.kind(),
          difference.detail());
    String state = differences.isEmpty() ? "MATCHED" : "DIFFERENCES";
    db.update(
        "UPDATE payment_reconciliation SET"
            + " status=?,checksum=?,payment_count=?,difference_count=?,fee_amount=?,last_error=NULL"
            + " WHERE id=?",
        state,
        checksum,
        seenPayments.size(),
        differences.size(),
        bill.feeAmount(),
        batch);
    return Map.of(
        "id",
        batch,
        "status",
        state,
        "payments",
        seenPayments.size(),
        "refundRequests",
        seenRefunds.size(),
        "differences",
        differences.size(),
        "feeAmount",
        bill.feeAmount());
  }

  private static void add(List<Difference> differences, String id, String kind, String detail) {
    differences.add(new Difference(id, kind, detail));
  }

  private static long number(Map<String, Object> value, String key) {
    return ((Number) value.get(key)).longValue();
  }

  private static boolean sameDay(Object value, LocalDate date) {
    if (value == null) return false;
    LocalDateTime time =
        value instanceof Timestamp stamp ? stamp.toLocalDateTime() : (LocalDateTime) value;
    return time.toLocalDate().equals(date);
  }
}
