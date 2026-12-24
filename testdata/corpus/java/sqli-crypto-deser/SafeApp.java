// SPDX-License-Identifier: Apache-2.0
package demo;

import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.List;

public class SafeApp {
    // Runtime.getRuntime().exec("comment only") and checkServerTrusted in comments must not fire.
    public void runSafe(Connection conn, String user) throws Exception {
        new ProcessBuilder("ping", "-c", "1", user).start();
        new ProcessBuilder(List.of("ping", "-c", "1", user)).start();
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM accounts WHERE owner = ?");
        ps.setString(1, user);
        ps.executeQuery();
        MessageDigest.getInstance("SHA-256");
    }
}
