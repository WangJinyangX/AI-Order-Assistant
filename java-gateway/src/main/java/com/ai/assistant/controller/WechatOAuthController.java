package com.ai.assistant.controller;

import com.ai.assistant.service.WechatOAuthService;
import com.ai.assistant.vo.Result;
import java.net.URI;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/integrations/wechat/oauth")
public class WechatOAuthController {
  private final WechatOAuthService oauth;

  public WechatOAuthController(WechatOAuthService oauth) {
    this.oauth = oauth;
  }

  @PostMapping("/start")
  public Result<Map<String, String>> start(
      @RequestParam(defaultValue = "/campus/") String returnTo) {
    return Result.success(oauth.start(returnTo));
  }

  @GetMapping("/callback")
  public ResponseEntity<Void> callback(@RequestParam String state, @RequestParam String code) {
    return ResponseEntity.status(302).location(URI.create(oauth.callback(state, code))).build();
  }
}
