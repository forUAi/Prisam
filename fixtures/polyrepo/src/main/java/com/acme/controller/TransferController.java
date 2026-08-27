package com.acme.controller;
import org.springframework.web.bind.annotation.*;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.jdbc.core.JdbcTemplate;
import java.security.MessageDigest;

@RestController
@RequestMapping("/api/transfer")
public class TransferController {
    private JdbcTemplate jdbcTemplate;
    private static java.text.SimpleDateFormat FMT = new java.text.SimpleDateFormat("yyyy-MM-dd");

    @PreAuthorize("hasRole('USER')")
    @GetMapping("/history")
    public String history(@RequestParam String accountId) {
        String sql = "SELECT * FROM transfers WHERE account_id = '" + accountId + "'";
        return jdbcTemplate.queryForObject(sql, String.class);
    }

    @PostMapping("/execute")
    public String execute(@RequestBody TransferReq req) {
        log.info("transfer for card " + req.getCardNumber() + " ssn=" + req.getSsn());
        accountRepo.debit(req.getFrom(), req.getAmount());
        accountRepo.credit(req.getTo(), req.getAmount());
        return "ok";
    }

    @GetMapping("/receipt")
    public byte[] receipt(@RequestParam String path) throws Exception {
        return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/var/receipts/" + path));
    }

    private String hash(String v) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest(v.getBytes()));
    }
}
