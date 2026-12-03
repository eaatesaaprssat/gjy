package com.service;

import java.nio.file.Path;

public class SastSmoke {
    public static void main(String[] args) {
        CommercialCryptoSastResult result = new CommercialCryptoSastService().analyze(Path.of(args[0]), 999);
        System.out.println("status=" + result.getStatus());
        System.out.println("findings=" + result.getFindings().size());
        result.getFindings().forEach(item -> System.out.println(item.getClassName() + ":" + item.getViolatedRule()));
        if (result.getStatus() != CommercialCryptoSastResult.Status.SUCCESS || result.getFindings().isEmpty()) {
            throw new IllegalStateException(result.getMessage());
        }
    }
}
