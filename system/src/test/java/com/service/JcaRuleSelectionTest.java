package com.service;

import java.lang.reflect.Method;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Checks the production rule selector without starting the web app or writing to a database. */
public final class JcaRuleSelectionTest {
    public static void main(String[] args) throws Exception {
        Method resolve = CommercialCryptoSastService.class.getDeclaredMethod("resolveRuleSets", Path.class);
        resolve.setAccessible(true);
        List<?> sets = (List<?>) resolve.invoke(null, Path.of(args[0]).toAbsolutePath());
        int jcaCount = 0;
        boolean lowLevelPresent = false;
        for (Object set : sets) {
            Method name = set.getClass().getDeclaredMethod("name");
            name.setAccessible(true);
            String value = (String) name.invoke(set);
            if (value.equals("SAST-JCA")) jcaCount++;
            if (value.equals("SAST-BouncyCastle-JCA")) throw new AssertionError("Legacy duplicate loaded");
            if (value.equals("SAST-BouncyCastle")) lowLevelPresent = true;
        }
        if (jcaCount != 1 || !lowLevelPresent) throw new AssertionError("Expected common JCA and BC low-level rules");
        Path work = Path.of(args[1]);
        Files.createDirectories(work);
        Files.writeString(work.resolve("SelectionProbe.java"),
                "import javax.crypto.Cipher;\nimport org.bouncycastle.crypto.engines.AESEngine;\n"
                + "import org.bouncycastle.crypto.engines.SM4Engine;\npublic class SelectionProbe {}\n");
        Method inspect = CommercialCryptoSastService.class.getDeclaredMethod("inspectJavaImports", Path.class, List.class);
        inspect.setAccessible(true);
        Object selection = inspect.invoke(null, work, sets);
        Method selected = selection.getClass().getDeclaredMethod("selectedRules", String.class);
        selected.setAccessible(true);
        List<?> jca = (List<?>) selected.invoke(selection, "SAST-JCA");
        List<?> bc = (List<?>) selected.invoke(selection, "SAST-BouncyCastle");
        List<?> gm = (List<?>) selected.invoke(selection, "国密规则");
        if (jca.size() != 1 || !jca.get(0).toString().endsWith("Cipher.crysl")) {
            throw new AssertionError("Standard Cipher must select exactly one JCA rule");
        }
        if (bc.isEmpty() || gm.isEmpty()) throw new AssertionError("BC AES/SM4 low-level coverage lost");
        System.out.println("PASS common JCA selected once; BC AES and commercial SM4 rules retained");
    }
}
