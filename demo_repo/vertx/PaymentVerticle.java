package com.acme.vertx;
import io.vertx.core.AbstractVerticle;
import io.vertx.ext.web.Router;

public class PaymentVerticle extends AbstractVerticle {
  public void start() {
    Router router = Router.router(vertx);
    router.post("/pay").handler(ctx -> {
      String amount = ctx.request().getParam("amount");
      String acct = ctx.request().getParam("account");
      pgClient.query("UPDATE balances SET amt = amt - " + amount + " WHERE id='" + acct + "'");
      ctx.response().putHeader("X-Trace", ctx.request().getHeader("X-Req")).end("ok");
    });
  }
}
