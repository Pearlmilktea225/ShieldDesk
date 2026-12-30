package tw.shielddesk.mobile;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

final class Apps {
    static final class Item {
        String id, name, why;
        int level;
    }

    private static final Set<String> STORES = new HashSet<>(Arrays.asList(
            "com.android.vending", "com.google.android.feedback", "com.sec.android.app.samsungapps",
            "com.huawei.appmarket", "com.xiaomi.mipicks", "com.xiaomi.market", "com.oppo.market",
            "com.heytap.market", "com.vivo.appstore", "com.amazon.venezia", "com.asus.appstore"));

    static List<Item> scan(Context c) {
        PackageManager pm = c.getPackageManager();
        Set<String> control = accessibility(c), admins = admins(c), listeners = listeners(c);
        List<Item> out = new ArrayList<>();
        for (PackageInfo p : pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
            ApplicationInfo i = p.applicationInfo;
            if (i == null || p.packageName.equals(c.getPackageName())) continue;
            if ((i.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0) continue;
            String from = null;
            try {
                from = pm.getInstallerPackageName(p.packageName);
            } catch (IllegalArgumentException e) {
                continue;
            }
            boolean outside = from == null || !STORES.contains(from);
            List<String> power = new ArrayList<>();
            if (control.contains(p.packageName)) power.add("可以看見並操作螢幕（無障礙）");
            if (admins.contains(p.packageName)) power.add("是裝置管理員");
            if (listeners.contains(p.packageName)) power.add("可以讀取所有通知，包含驗證碼");
            if (granted(p, "android.permission.READ_SMS") || granted(p, "android.permission.RECEIVE_SMS")) power.add("可以讀取簡訊，包含驗證碼");
            if (!outside && power.isEmpty()) continue;
            Item x = new Item();
            x.id = p.packageName;
            x.name = String.valueOf(pm.getApplicationLabel(i));
            x.level = outside && !power.isEmpty() ? 2 : outside ? 1 : 0;
            StringBuilder b = new StringBuilder(outside ? "不是從應用程式商店安裝" : "");
            for (String s : power) b.append(b.length() > 0 ? "\n" : "").append(s);
            x.why = b.toString();
            out.add(x);
        }
        Collections.sort(out, new Comparator<Item>() {
            @Override
            public int compare(Item a, Item b) {
                return a.level != b.level ? b.level - a.level : a.name.compareToIgnoreCase(b.name);
            }
        });
        return out;
    }

    private static boolean granted(PackageInfo p, String name) {
        if (p.requestedPermissions == null || p.requestedPermissionsFlags == null) return false;
        for (int i = 0; i < p.requestedPermissions.length; i++)
            if (name.equals(p.requestedPermissions[i])) return (p.requestedPermissionsFlags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
        return false;
    }

    private static Set<String> accessibility(Context c) {
        Set<String> s = new HashSet<>();
        AccessibilityManager m = (AccessibilityManager) c.getSystemService(Context.ACCESSIBILITY_SERVICE);
        if (m == null) return s;
        for (AccessibilityServiceInfo i : m.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK))
            if (i.getResolveInfo() != null && i.getResolveInfo().serviceInfo != null) s.add(i.getResolveInfo().serviceInfo.packageName);
        return s;
    }

    private static Set<String> admins(Context c) {
        Set<String> s = new HashSet<>();
        DevicePolicyManager m = (DevicePolicyManager) c.getSystemService(Context.DEVICE_POLICY_SERVICE);
        List<ComponentName> l = m == null ? null : m.getActiveAdmins();
        if (l != null) for (ComponentName n : l) s.add(n.getPackageName());
        return s;
    }

    private static Set<String> listeners(Context c) {
        Set<String> s = new HashSet<>();
        String v = null;
        try {
            v = Settings.Secure.getString(c.getContentResolver(), "enabled_notification_listeners");
        } catch (SecurityException e) {
            return s;
        }
        if (v != null) for (String x : v.split(":")) {
            ComponentName n = ComponentName.unflattenFromString(x);
            if (n != null) s.add(n.getPackageName());
        }
        return s;
    }
}
