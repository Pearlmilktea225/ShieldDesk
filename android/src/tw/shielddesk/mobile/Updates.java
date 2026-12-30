package tw.shielddesk.mobile;

import android.content.Context;
import android.content.pm.PackageManager;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import org.json.JSONException;
import org.json.JSONObject;

final class Updates {
    static final String PAGE = "https://github.com/Pearlmilktea225/ShieldDesk/releases/latest";

    static String current(Context c) {
        try {
            return c.getPackageManager().getPackageInfo(c.getPackageName(), 0).versionName;
        } catch (PackageManager.NameNotFoundException e) {
            return "";
        }
    }

    static String newer(Context c) {
        HttpURLConnection h = null;
        try {
            h = (HttpURLConnection) new URL(PAGE + "/download/update.json").openConnection();
            h.setConnectTimeout(10000);
            h.setReadTimeout(10000);
            if (h.getResponseCode() != 200) return null;
            InputStream in = h.getInputStream();
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] k = new byte[2048];
            for (int n; (n = in.read(k)) > 0 && b.size() < 8192; ) b.write(k, 0, n);
            String v = new JSONObject(b.toString("UTF-8")).optString("android");
            return later(v, current(c)) ? v : null;
        } catch (IOException | JSONException e) {
            return null;
        } finally {
            if (h != null) h.disconnect();
        }
    }

    static boolean later(String a, String b) {
        if (!a.matches("\\d{1,6}\\.\\d{1,6}\\.\\d{1,6}") || !b.matches("\\d{1,6}\\.\\d{1,6}\\.\\d{1,6}")) return false;
        String[] x = a.split("\\."), y = b.split("\\.");
        for (int i = 0; i < 3; i++) {
            int d = Integer.parseInt(x[i]) - Integer.parseInt(y[i]);
            if (d != 0) return d > 0;
        }
        return false;
    }
}
