package com.ai.assistant.controller;

import com.ai.assistant.security.UserContext;
import com.ai.assistant.service.*;
import com.ai.assistant.vo.Result;
import jakarta.servlet.http.HttpServletRequest;
import java.time.LocalDate;
import java.util.*;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
public class ProviderPaymentController {
  private final ProviderPaymentService payments;
  private final PaymentAdministrationService administration;
  private final IntegrationCapabilities capabilities;

  public ProviderPaymentController(
      ProviderPaymentService payments,
      PaymentAdministrationService administration,
      IntegrationCapabilities capabilities) {
    this.payments = payments;
    this.administration = administration;
    this.capabilities = capabilities;
  }

  @GetMapping("/integrations/capabilities")
  public Result<?> capabilities() {
    return Result.success(capabilities.snapshot());
  }

  @PostMapping("/payments")
  public Result<?> create(
      @RequestBody ProviderPaymentService.Input input, HttpServletRequest request) {
    return Result.success(payments.create(input, request.getRemoteAddr()));
  }

  @GetMapping("/payments/{id}")
  public Result<?> session(@PathVariable String id) {
    UserContext.requireRole("CUSTOMER");
    return Result.success(payments.session(id, UserContext.getCurrentId()));
  }

  @PostMapping({"/callbacks/wechatpay/payment", "/callbacks/wechatpay/refund"})
  public ResponseEntity<Void> callback(
      @RequestHeader Map<String, String> headers,
      @RequestBody String body,
      HttpServletRequest request) {
    var normalized = new HashMap<String, String>();
    headers.forEach((k, v) -> normalized.put(k.toLowerCase(Locale.ROOT), v));
    payments.callback(
        request.getRequestURI().endsWith("/payment") ? "PAYMENT" : "REFUND", normalized, body);
    return ResponseEntity.noContent().build();
  }

  @GetMapping("/platform/payments")
  public Result<?> list(
      @RequestParam(defaultValue = "9223372036854775807") long before,
      @RequestParam(defaultValue = "100") int limit) {
    return Result.success(administration.list(before, limit));
  }

  @PostMapping("/platform/payments/{id}/query")
  public Result<?> query(@PathVariable String id) {
    administration.query(id);
    return Result.success(null);
  }

  @GetMapping("/platform/refunds")
  public Result<?> refunds(@RequestParam(defaultValue = "100") int limit) {
    return Result.success(administration.refunds(limit));
  }

  @PostMapping("/platform/refunds/{id}/retry")
  public Result<?> retry(@PathVariable String id) {
    payments.retryRefund(id);
    return Result.success(null);
  }

  @GetMapping("/platform/reconciliation")
  public Result<?> reconciliation() {
    return Result.success(administration.reconciliation());
  }

  @PostMapping("/platform/reconciliation")
  public Result<?> reconcile(@RequestParam LocalDate date) {
    return Result.success(administration.reconcile(date));
  }

  public record Resolution(String reason) {}

  @PostMapping("/platform/reconciliation/differences/{id}/resolve")
  public Result<?> resolve(@PathVariable long id, @RequestBody Resolution input) {
    administration.resolve(id, input.reason());
    return Result.success(null);
  }

  @GetMapping("/platform/merchant-payments")
  public Result<?> bindings() {
    return Result.success(administration.bindings());
  }

  public record Binding(String subMchId, boolean enabled) {}

  @PutMapping("/platform/merchant-payments/{id}")
  public Result<?> binding(@PathVariable long id, @RequestBody Binding input) {
    administration.binding(id, input.subMchId(), input.enabled());
    return Result.success(null);
  }

  @GetMapping("/admin/platform-coupons")
  public Result<?> participation() {
    return Result.success(administration.participation());
  }

  public record Participation(boolean participating) {}

  @PutMapping("/admin/platform-coupons/{id}/participation")
  public Result<?> participation(@PathVariable long id, @RequestBody Participation input) {
    administration.participation(id, input.participating());
    return Result.success(null);
  }

}
