package com.acme;
import javax.validation.Valid;
import org.owasp.encoder.Encode;

public class ValidationAndEncoding {
    // GUARD: input_validation, restrict, scope=method, subject=body
    public void create(@Valid OrderRequest body) { repo.save(body); }

    // GUARD: output_encoding, restrict, scope=statement, subject=name
    public String render(String name) {
        return "<div>" + Encode.forHtml(name) + "</div>";
    }
}
