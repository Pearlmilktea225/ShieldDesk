package tw.shielddesk.mobile;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.IDN;
import java.net.URL;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.json.JSONArray;
import org.json.JSONObject;

final class Links {
    static final class Result {
        String host = "", main = "", error;
        int level;
        final List<String[]> notes = new ArrayList<>();

        void add(int l, String title, String text) {
            level = Math.max(level, l);
            notes.add(new String[] {String.valueOf(l), title, text});
        }
    }

    private static final String[][] BRANDS = {
        {"Google", "google gmail youtube", "(google\\.(com|co|[a-z]{2})(\\.[a-z]{2})?|gmail\\.com|youtube\\.com|withgoogle\\.com)"},
        {"Apple", "apple icloud appleid", "(apple|icloud)\\.com"},
        {"LINE", "line", "(line\\.me|line\\.biz|linecorp\\.com|line-scdn\\.net)"},
        {"Facebook", "facebook messenger", "(facebook|messenger|fb)\\.com"},
        {"Instagram", "instagram", "instagram\\.com"},
        {"Microsoft", "microsoft outlook office365", "(microsoft|outlook|office|microsoftonline)\\.com"},
        {"Netflix", "netflix", "netflix\\.com"},
        {"PayPal", "paypal", "paypal\\.com"},
        {"蝦皮", "shopee", "shopee\\.(tw|com|sg|co\\.th|co\\.id|vn|ph|com\\.my|com\\.br)"},
        {"Discord", "discord", "(discord\\.com|discord\\.gg|discordapp\\.com)"},
        {"Steam", "steamcommunity steampowered", "(steamcommunity|steampowered)\\.com"},
        {"Roblox", "roblox", "roblox\\.com"}
    };
    private static final Pattern FIND = Pattern.compile("(https?://[^\\s\"<>，。、）」]+)|((?<![\\w@.-])([\\w-]+\\.)+[a-zA-Z]{2,}(/[^\\s\"<>，。、）」]*)?)", Pattern.CASE_INSENSITIVE);
    private static final Pattern PARTS = Pattern.compile("^(https?)://([^/?#\\\\]*)([^?#]*).*$", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);

    static String find(String text) {
        Matcher m = FIND.matcher(text == null ? "" : text);
        return m.find() ? m.group() : null;
    }

    static Result inspect(String url) {
        Result r = new Result();
        if (!url.toLowerCase(Locale.ROOT).startsWith("http")) url = "https://" + url;
        Matcher m = PARTS.matcher(url);
        if (!m.matches()) {
            r.error = "網址不完整，請重新複製。";
            return r;
        }
        String auth = m.group(2), path = m.group(3).toLowerCase(Locale.ROOT);
        int at = auth.lastIndexOf('@');
        String h = auth.substring(at + 1);
        boolean six = h.startsWith("[");
        if (!six) h = h.replaceAll(":\\d*$", "");
        h = h.replaceAll("\\.$", "").toLowerCase(Locale.ROOT);
        try {
            if (!six) h = IDN.toASCII(h).toLowerCase(Locale.ROOT);
        } catch (IllegalArgumentException e) {
            r.error = "網站名稱不正確，不要打開。";
            r.level = 2;
            return r;
        }
        boolean ip = six || h.matches("\\d+(\\.\\d+){3}");
        if (!ip && (!h.contains(".") || !h.matches("[a-z0-9._-]+"))) {
            r.error = "看不出網站名稱，請貼上完整網址。";
            return r;
        }
        r.host = h;
        String[] p = h.split("\\.");
        int n = p.length > 2 && (p[p.length - 2] + "." + p[p.length - 1]).matches("(com|org|net|gov|edu|idv|co|ac|go|or|ne|game|club)\\.[a-z]{2}") ? 3 : 2;
        r.main = ip ? h : join(p, Math.max(0, p.length - n));
        if (at >= 0) r.add(2, "隱藏真正的網站", "@ 前面的文字只是裝飾，實際會前往 " + h);
        if (ip) r.add(2, "只有數字位址", "公開網站很少直接使用數字位址");
        List<String> words = Arrays.asList(h.split("[.-]"));
        brand:
        for (String[] b : BRANDS) {
            if (r.main.matches(b[2])) continue;
            List<String> keys = Arrays.asList(b[1].split(" "));
            for (String w : words) {
                boolean same = keys.contains(w), fake = false;
                if (!same) for (String k : keys) if (k.length() > 4 && (plain(w).equals(k) || k.length() > 5 && near(plain(w), k))) fake = true;
                if (same || fake) {
                    r.add(2, (fake ? "名稱仿冒 " : "借用 ") + b[0], "真正的網站是 " + r.main + "，不在已知的官方網域內");
                    break brand;
                }
            }
        }
        if (words.contains("gov") && !h.matches("(.*\\.)?gov(\\.[a-z]{2})?")) r.add(2, "假裝政府網站", "台灣政府網站的結尾是 .gov.tw");
        if (h.contains("xn--")) r.add(1, "含有特殊文字", "部分外文字母和英文看起來一樣");
        if (r.main.matches("bit\\.ly|tinyurl\\.com|t\\.co|is\\.gd|reurl\\.cc|ppt\\.cc|lihi\\d?\\.(cc|com|tv)|pse\\.is|cutt\\.ly|rb\\.gy")) r.add(1, "縮網址", "看不到真正的目的地");
        if (path.matches(".*\\.(apk|xapk|apks|exe|msi|mobileconfig)")) r.add(2, "會下載安裝檔", "App 只從 Play 商店安裝");
        if (m.group(1).equalsIgnoreCase("http")) r.add(1, "沒有加密", "不要在這個頁面輸入資料");
        return r;
    }

    private static String join(String[] p, int from) {
        StringBuilder b = new StringBuilder();
        for (int i = from; i < p.length; i++) b.append(i > from ? "." : "").append(p[i]);
        return b.toString();
    }

    private static String plain(String s) {
        return s.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('5', 's').replace("rn", "m").replace("vv", "w");
    }

    private static boolean near(String a, String b) {
        if (Math.abs(a.length() - b.length()) > 1) return false;
        int i = 0, j = 0;
        while (i < a.length() && i < b.length() && a.charAt(i) == b.charAt(i)) i++;
        while (j < a.length() - i && j < b.length() - i && a.charAt(a.length() - 1 - j) == b.charAt(b.length() - 1 - j)) j++;
        return a.length() - i - j <= 1 && b.length() - i - j <= 1;
    }

    static void lookup(Result r) {
        if (r.host.startsWith("[") || r.host.matches("[\\d.]+")) return;
        HttpURLConnection c = null;
        try {
            c = (HttpURLConnection) new URL("https://security.cloudflare-dns.com/dns-query?type=A&name=" + URLEncoder.encode(r.host, "UTF-8")).openConnection();
            c.setConnectTimeout(8000);
            c.setReadTimeout(8000);
            c.setRequestProperty("Accept", "application/dns-json");
            if (c.getResponseCode() != 200) throw new java.io.IOException();
            InputStream in = c.getInputStream();
            ByteArrayOutputStream b = new ByteArrayOutputStream();
            byte[] k = new byte[4096];
            for (int n; (n = in.read(k)) > 0 && b.size() < 262144; ) b.write(k, 0, n);
            JSONObject o = new JSONObject(b.toString("UTF-8"));
            JSONArray a = o.optJSONArray("Answer");
            if (a != null) for (int i = 0; i < a.length(); i++)
                if ("0.0.0.0".equals(a.getJSONObject(i).optString("data"))) {
                    r.add(2, "已列入惡意網站名單", "Cloudflare 判定為惡意網站");
                    return;
                }
            if (o.optInt("Status") == 3) r.add(1, "網域不存在", "可能打錯，或詐騙網站已被撤銷");
            else if (o.optInt("Status") != 0) throw new java.io.IOException();
            else r.add(0, "惡意網站名單", "不在名單上");
        } catch (Exception e) {
            r.add(1, "名單查詢失敗", "沒有連上網路，只比對了偽裝手法");
        } finally {
            if (c != null) c.disconnect();
        }
    }
}
