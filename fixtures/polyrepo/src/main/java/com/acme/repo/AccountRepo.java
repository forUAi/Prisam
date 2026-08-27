package com.acme.repo;
import org.springframework.stereotype.Repository;

@Repository
public class AccountRepo {
    public Account findById(String id) {
        return em.createQuery("FROM Account WHERE id = " + id).getSingleResult();
    }
    public void debit(String acct, double amt) { em.persist(new Ledger(acct, -amt)); }
    public void credit(String acct, double amt) { em.persist(new Ledger(acct, amt)); }
}
