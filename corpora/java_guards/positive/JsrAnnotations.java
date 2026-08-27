package com.acme;
import javax.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;

public class JsrAnnotations {
    // GUARD: authz, restrict, scope=method, subject=admin
    @RolesAllowed("admin")
    public void deleteAccount(String id) {}

    // GUARD: authz, restrict, scope=method, subject=ROLE_OPS
    @Secured("ROLE_OPS")
    public void rotateKeys() {}
}
