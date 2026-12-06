// SPDX-License-Identifier: Apache-2.0
package demo;

import java.io.InputStream;
import java.io.ObjectInputStream;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.sql.Connection;
import javax.net.ssl.X509TrustManager;

public class UnsafeApp implements X509TrustManager {
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    public void checkClientTrusted(X509Certificate[] c, String a) {}
    public void checkServerTrusted(X509Certificate[] c, String a) {}

    public void runAll(Connection conn, String user, InputStream untrusted) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + user);
        String sql = "SELECT * FROM accounts WHERE owner = '" + user + "'";
        conn.createStatement().executeQuery(sql);
        MessageDigest.getInstance("MD5");
        ObjectInputStream ois = new ObjectInputStream(untrusted);
        ois.readObject();
    }
}
