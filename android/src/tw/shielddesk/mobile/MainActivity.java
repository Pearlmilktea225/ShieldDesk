package tw.shielddesk.mobile;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.Toast;
import java.text.ParseException;
import java.text.SimpleDateFormat;
import java.util.List;
import java.util.Locale;

public class MainActivity extends Activity {
    private static final String DNS = "security.cloudflare-dns.com";
    private Ui ui;
    private int turn;
    private String fresh;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        ui = new Ui(this);
        WatchJob.schedule(this);
        if (Build.VERSION.SDK_INT >= 33 && b == null && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED)
            requestPermissions(new String[] {"android.permission.POST_NOTIFICATIONS"}, 1);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    private void refresh() {
        final int me = ++turn;
        if (ui.page.getChildCount() == 0) ui.text(ui.page, "正在檢查手機", 22, ui.ink, true);
        new Thread(new Runnable() {
            @Override
            public void run() {
                final List<Apps.Item> list = Apps.scan(MainActivity.this);
                WatchJob.remember(MainActivity.this, list, false);
                if (fresh == null) lookForUpdate();
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (me == turn && !isDestroyed()) draw(list);
                    }
                });
            }
        }).start();
    }

    private void lookForUpdate() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                final String v = Updates.newer(MainActivity.this);
                if (v == null) return;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (isDestroyed() || fresh != null) return;
                        fresh = v;
                        refresh();
                    }
                });
            }
        }).start();
    }

    private void draw(List<Apps.Item> apps) {
        ui.page.removeAllViews();
        int bad = 0, unsure = 0;
        for (Apps.Item i : apps) {
            if (i.level == 2) bad++;
            if (i.level == 1) unsure++;
        }
        boolean lock = ((KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE)).isDeviceSecure();
        boolean usb = Settings.Global.getInt(getContentResolver(), Settings.Global.ADB_ENABLED, 0) == 1;
        long days = patchAge();
        String dns = privateDns();
        boolean filtered = DNS.equals(dns);
        int todo = (lock ? 0 : 1) + (usb ? 1 : 0) + (days > 120 ? 1 : 0) + (filtered ? 0 : 1);
        ui.text(ui.page, "資安防護台", 14, ui.sub, false);
        ui.text(ui.page, bad > 0 ? "有 " + bad + " 個可疑 App" : todo > 0 ? "有 " + todo + " 項設定需要調整" : "沒有發現問題", 24, bad > 0 ? ui.red : todo > 0 ? ui.amber : ui.green, true).setPadding(0, ui.dp(2), 0, ui.dp(4));
        ui.text(ui.page, "背景約每 15 分鐘檢查一次新安裝的 App，發現可疑時會通知。", 14, ui.sub, false);
        ui.button(ui.page, "檢查網址", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, LinkActivity.class));
            }
        });

        ui.section("系統設定");
        LinearLayout r = ui.row("惡意網址過濾", filtered ? "已開啟" : "未開啟", filtered ? ui.green : ui.amber, filtered ? "所有 App 都連不到已知的惡意網站。" : "複製位址後，到設定搜尋「私人 DNS」，選「供應商主機名稱」並貼上。" + (dns == null ? "" : "目前使用 " + dns + "。"));
        if (!filtered) {
            LinearLayout l = ui.actions(r);
            ui.action(l, "複製位址", new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    ((ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("DNS", DNS));
                    Toast.makeText(MainActivity.this, "已複製 " + DNS, Toast.LENGTH_SHORT).show();
                }
            });
            ui.action(l, "打開設定", open(Settings.ACTION_WIRELESS_SETTINGS));
        }
        r = ui.row("螢幕鎖定", lock ? "已設定" : "未設定", lock ? ui.green : ui.red, lock ? "" : "手機遺失時，任何人都能打開。");
        if (!lock) ui.action(ui.actions(r), "前往設定", open("android.app.action.SET_NEW_PASSWORD"));
        r = ui.row("安全性更新", days < 0 ? "無法讀取" : days > 120 ? "需要更新" : "正常", days < 0 ? ui.sub : days > 120 ? ui.amber : ui.green, "修補日期 " + Build.VERSION.SECURITY_PATCH + (days > 120 ? "，已經 " + days + " 天。手機不再提供更新時，避免用來操作銀行。" : ""));
        if (days > 120) ui.action(ui.actions(r), "檢查更新", open("android.settings.SYSTEM_UPDATE_SETTINGS"));
        r = ui.row("USB 偵錯", usb ? "開啟中" : "已關閉", usb ? ui.amber : ui.green, usb ? "接上陌生電腦時可能被安裝程式，沒有在開發就關閉。" : "");
        if (usb) ui.action(ui.actions(r), "前往設定", open(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS));

        ui.section("App 檢查");
        if (apps.isEmpty()) ui.text(ui.page, "所有 App 都來自應用程式商店，也沒有 App 取得高風險權限。", 14, ui.sub, false).setPadding(0, ui.dp(12), 0, 0);
        for (final Apps.Item i : apps) {
            r = ui.row(i.name, i.level == 2 ? "可疑" : i.level == 1 ? "來源不明" : "權限較高", i.level == 2 ? ui.red : i.level == 1 ? ui.amber : ui.sub, i.why + "\n" + i.id);
            LinearLayout l = ui.actions(r);
            ui.action(l, "檢視權限", new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    go(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", i.id, null)));
                }
            });
            ui.action(l, "解除安裝", new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    go(new Intent(Intent.ACTION_DELETE, Uri.fromParts("package", i.id, null)));
                }
            });
        }
        if (bad + unsure > 0) ui.text(ui.page, "自己安裝的開發版或學校指定的 App 也會列出。不認識又無法解除安裝時，先在「裝置管理員應用程式」取消它的權限。", 13, ui.sub, false).setPadding(0, ui.dp(12), 0, 0);
        ui.section("其他");
        LinearLayout u = ui.row("App 版本", fresh == null ? Updates.current(this) : "有新版本 " + fresh, fresh == null ? ui.sub : ui.amber, fresh == null ? "每天檢查一次更新。" : "下載 ShieldDesk.apk 後點開，直接覆蓋安裝。");
        if (fresh != null) ui.action(ui.actions(u), "前往下載", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                go(new Intent(Intent.ACTION_VIEW, Uri.parse(Updates.PAGE)));
            }
        });
        ui.action(ui.actions(ui.row("Play 安全防護", "", ui.sub, "由 Google 比對惡意 App 名單。打開 Play 商店，點右上角頭像，選「Play 安全防護」。")), "打開 Play 商店", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent i = getPackageManager().getLaunchIntentForPackage("com.android.vending");
                if (i != null) go(i);
                else Toast.makeText(MainActivity.this, "這支手機沒有 Play 商店", Toast.LENGTH_SHORT).show();
            }
        });
    }

    private View.OnClickListener open(final String action) {
        return new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                go(new Intent(action));
            }
        };
    }

    private void go(Intent i) {
        try {
            startActivity(i);
        } catch (RuntimeException e) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            } catch (RuntimeException x) {
                Toast.makeText(this, "請手動打開手機的設定", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private long patchAge() {
        try {
            return (System.currentTimeMillis() - new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT).parse(Build.VERSION.SECURITY_PATCH).getTime()) / 86400000L;
        } catch (ParseException e) {
            return -1;
        }
    }

    private String privateDns() {
        if (Build.VERSION.SDK_INT < 28) return null;
        ConnectivityManager m = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        LinkProperties p = m.getLinkProperties(m.getActiveNetwork());
        if (p == null) return null;
        try {
            return (String) LinkProperties.class.getMethod("getPrivateDnsServerName").invoke(p);
        } catch (ReflectiveOperationException e) {
            return null;
        }
    }
}
