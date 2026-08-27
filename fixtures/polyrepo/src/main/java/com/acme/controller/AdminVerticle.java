package com.acme.controller;
import io.vertx.core.AbstractVerticle;
import io.vertx.ext.web.Router;

public class AdminVerticle extends AbstractVerticle {
    @Override
    public void start() {
        Router router = Router.router(vertx);
        router.get("/admin/users").handler(ctx -> {
            String q = ctx.request().getParam("q");
            client.query("SELECT * FROM users WHERE name LIKE '%" + q + "%'").execute();
        });
        router.post("/admin/fetch").handler(ctx -> {
            String url = ctx.request().getParam("target");
            webClient.getAbs(url).send();
        });
        vertx.createHttpServer().requestHandler(router).listen(8080);
    }
}
