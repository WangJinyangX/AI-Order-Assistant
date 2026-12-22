package com.ai.assistant.service;

import com.ai.assistant.security.UserContext;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/** Platform payment operations, partner merchant bindings and coupon participation. */
@Service
public class PaymentAdministrationService {
  private final ProviderPaymentService payments;
  private final JdbcTemplate db;
  private final TransactionTemplate tx;
  private final AuditService audit;
  private final ObjectProvider<PaymentReconciliationService> reconciliation;

  public PaymentAdministrationService(
      ProviderPaymentService payments,
      JdbcTemplate db,
      PlatformTransactionManager manager,
      AuditService audit,
      ObjectProvider<PaymentReconciliationService> reconciliation) {
    this.payments = payments;
    this.db = db;
    this.tx = new TransactionTemplate(manager);
    this.audit = audit;
    this.reconciliation = reconciliation;
  }

  public List<Map<String, Object>> list(long before, int limit) {
    UserContext.requireRole("PLATFORM_ADMIN");
    checkLimit(limit);
    if (before <= 0) throw new IllegalArgumentException("时间游标无效");
    java.time.LocalDateTime cursor =
        java.time.Instant.ofEpochMilli(Math.min(before, 4102444800000L))
            .atZone(java.time.ZoneId.of("Asia/Shanghai"))
            .toLocalDateTime();
    return db.queryForList(
        "SELECT"
            + " id,source_type,source_id,mode,scene,status,amount,expires_at,created_at,close_requested,attempts,last_error"
            + " FROM provider_payment WHERE created_at<? ORDER BY created_at DESC,id DESC LIMIT"
            + " ?",
        cursor,
        limit);
  }

  public void query(String id) {
    UserContext.requireRole("PLATFORM_ADMIN");
    db.update(
        "UPDATE provider_payment SET"
            + " attempts=0,next_attempt_at=NOW(),status=IF(status='REVIEW','UNKNOWN',status) WHERE"
            + " id=? AND (lease_until IS NULL OR lease_until<NOW())",
        id);
    audit.record(null, "PAYMENT_REQUERY_REQUESTED", id);
    payments.query(id);
  }

  public List<Map<String, Object>> refunds(int limit) {
    UserContext.requireRole("PLATFORM_ADMIN");
    checkLimit(limit);
    return db.queryForList(
        "SELECT"
            + " id,operation_key,payment_id,order_id,amount,status,created_at,attempts,last_error"
            + " FROM provider_refund ORDER BY created_at DESC,id DESC LIMIT ?",
        limit);
  }

  public Map<String, Object> reconciliation() {
    UserContext.requireRole("PLATFORM_ADMIN");
    return Map.of(
        "batches",
        db.queryForList(
            "SELECT * FROM payment_reconciliation ORDER BY bill_date DESC,id DESC LIMIT 100"),
        "differences",
        db.queryForList(
            "SELECT * FROM payment_reconciliation_difference ORDER BY id DESC LIMIT 200"));
  }

  public Map<String, Object> reconcile(LocalDate date) {
    UserContext.requireRole("PLATFORM_ADMIN");
    reconciliation.getObject().reconcile(date);
    audit.record(null, "RECONCILIATION_REQUESTED", date);
    return reconciliation();
  }

  public void resolve(long id, String reason) {
    UserContext.requireRole("PLATFORM_ADMIN");
    if (reason == null || reason.isBlank() || reason.length() > 500)
      throw new IllegalArgumentException("处理说明需1-500字");
    db.update(
        "UPDATE payment_reconciliation_difference SET resolution=?,resolved_by=?,resolved_at=NOW()"
            + " WHERE id=? AND resolved_at IS NULL",
        reason,
        UserContext.actor(),
        id);
    audit.record(null, "RECONCILIATION_DIFFERENCE_RESOLVED", id);
  }

  public List<Map<String, Object>> bindings() {
    UserContext.requireRole("PLATFORM_ADMIN");
    return db.queryForList(
        "SELECT m.id merchant_id,m.name,b.sub_mch_id,b.enabled,b.updated_at FROM merchant m"
            + " LEFT JOIN merchant_payment_binding b ON b.merchant_id=m.id ORDER BY m.id LIMIT"
            + " 500");
  }

  public void binding(long id, String subMchId, boolean enabled) {
    UserContext.requireRole("PLATFORM_ADMIN");
    if (subMchId == null || !subMchId.matches("[0-9]{6,32}"))
      throw new IllegalArgumentException("子商户号无效");
    tx.executeWithoutResult(
        s -> {
          if (db.queryForList("SELECT id FROM merchant WHERE id=? FOR UPDATE", id).isEmpty())
            throw new IllegalArgumentException("商户不存在");
          var duplicate =
              db.queryForList(
                  "SELECT merchant_id FROM merchant_payment_binding WHERE sub_mch_id=?",
                  subMchId);
          if (!duplicate.isEmpty()
              && ((Number) duplicate.getFirst().get("merchant_id")).longValue() != id)
            throw BusinessException.conflict("子商户号已绑定其他店铺", null);
          if (db.queryForList(
                  "SELECT merchant_id FROM merchant_payment_binding WHERE merchant_id=?", id)
              .isEmpty())
            db.update(
                "INSERT INTO merchant_payment_binding(merchant_id,sub_mch_id,enabled)"
                    + " VALUES(?,?,?)",
                id,
                subMchId,
                enabled);
          else
            db.update(
                "UPDATE merchant_payment_binding SET sub_mch_id=?,enabled=?,updated_at=NOW() WHERE"
                    + " merchant_id=?",
                subMchId,
                enabled,
                id);
          audit.record(id, "PAYMENT_BINDING_UPDATED", id);
        });
  }

  public List<Map<String, Object>> participation() {
    UserContext.requireRole("OWNER");
    return db.queryForList(
        "SELECT c.*,COALESCE(p.participating,FALSE) participating FROM coupon_campaign c LEFT"
            + " JOIN platform_coupon_participation p ON p.campaign_id=c.id AND p.merchant_id=?"
            + " WHERE c.merchant_id IS NULL ORDER BY c.id DESC LIMIT 200",
        UserContext.merchantId());
  }

  public void participation(long id, boolean participating) {
    UserContext.requireRole("OWNER");
    tx.executeWithoutResult(
        s -> {
          if (db.queryForList(
                  "SELECT id FROM coupon_campaign WHERE id=? AND merchant_id IS NULL FOR SHARE", id)
              .isEmpty()) throw new IllegalArgumentException("平台活动不存在");
          db.update(
              "INSERT INTO platform_coupon_participation(campaign_id,merchant_id,participating)"
                  + " VALUES(?,?,?) ON DUPLICATE KEY UPDATE"
                  + " participating=VALUES(participating),updated_at=NOW()",
              id,
              UserContext.merchantId(),
              participating);
          audit.record("PLATFORM_COUPON_PARTICIPATION", id);
        });
  }

  private static void checkLimit(int limit) {
    if (limit < 1 || limit > 200) throw new IllegalArgumentException("limit需1-200");
  }
}
