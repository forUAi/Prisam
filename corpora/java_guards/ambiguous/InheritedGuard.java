package com.acme;
import org.springframework.security.access.prepost.PreAuthorize;

// AMBIGUOUS: class-level annotation; whether it covers overridden methods in
// subclasses depends on proxying and on whether the subclass re-declares it.
@PreAuthorize("hasRole('ROLE_BASE')")
public class InheritedGuard {
    public void inherited() { doWork(); }
}
