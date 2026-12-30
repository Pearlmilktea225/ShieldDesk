package tw.shielddesk.mobile;

import android.app.Activity;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

final class Ui {
    final Activity a;
    final int bg, ink, sub, line, red, amber, green, link;
    final LinearLayout page;

    Ui(Activity a) {
        this.a = a;
        boolean night = (a.getResources().getConfiguration().uiMode & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        bg = night ? 0xff1e1f21 : 0xffffffff;
        ink = night ? 0xffe6e7e9 : 0xff1c1f23;
        sub = night ? 0xff9aa0a7 : 0xff626970;
        line = night ? 0xff34373b : 0xffdfe2e5;
        red = night ? 0xfff28b82 : 0xffb3261e;
        amber = night ? 0xffe3b35c : 0xff8a5a00;
        green = night ? 0xff81c995 : 0xff1b6e3c;
        link = night ? 0xff8ab4f0 : 0xff1f5fa8;
        page = new LinearLayout(a);
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(20), dp(20), dp(20), dp(40));
        ScrollView s = new ScrollView(a);
        s.setBackgroundColor(bg);
        s.setFitsSystemWindows(true);
        s.addView(page);
        a.setContentView(s);
        a.getWindow().setStatusBarColor(bg);
        a.getWindow().setNavigationBarColor(bg);
        s.setSystemUiVisibility(night ? 0 : 0x2000 | 0x10);
    }

    int dp(int v) {
        return Math.round(v * a.getResources().getDisplayMetrics().density);
    }

    TextView text(ViewGroup to, String s, int size, int color, boolean bold) {
        TextView t = new TextView(a);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(color);
        t.setLineSpacing(0, 1.15f);
        if (bold) t.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        to.addView(t, new LinearLayout.LayoutParams(-1, -2));
        return t;
    }

    void section(String s) {
        text(page, s, 15, ink, true).setPadding(0, dp(30), 0, dp(8));
        rule();
    }

    void rule() {
        View v = new View(a);
        v.setBackgroundColor(line);
        page.addView(v, new LinearLayout.LayoutParams(-1, Math.max(1, dp(1) / 2)));
    }

    LinearLayout row(String title, String state, int color, String detail) {
        LinearLayout box = new LinearLayout(a);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(0, dp(12), 0, dp(12));
        LinearLayout top = new LinearLayout(a);
        TextView t = text(top, title, 15, ink, false);
        t.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
        TextView s = text(top, state, 14, color, false);
        s.setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
        s.setPadding(dp(12), 0, 0, 0);
        box.addView(top);
        if (!detail.isEmpty()) text(box, detail, 13, sub, false).setPadding(0, dp(2), 0, 0);
        page.addView(box);
        rule();
        return box;
    }

    TextView action(LinearLayout to, String s, View.OnClickListener f) {
        TextView t = new TextView(a);
        t.setText(s);
        t.setTextSize(14);
        t.setTextColor(link);
        t.setMinHeight(dp(44));
        t.setGravity(Gravity.CENTER_VERTICAL);
        t.setPadding(0, 0, dp(24), 0);
        t.setClickable(true);
        t.setFocusable(true);
        t.setOnClickListener(f);
        to.addView(t);
        return t;
    }

    LinearLayout actions(LinearLayout box) {
        LinearLayout l = new LinearLayout(a);
        box.addView(l);
        return l;
    }

    TextView button(ViewGroup to, String s, View.OnClickListener f) {
        TextView t = new TextView(a);
        t.setText(s);
        t.setTextSize(15);
        t.setTextColor(ink);
        t.setGravity(Gravity.CENTER);
        t.setMinHeight(dp(46));
        GradientDrawable d = new GradientDrawable();
        d.setStroke(dp(1), line);
        d.setCornerRadius(dp(4));
        t.setBackground(d);
        t.setClickable(true);
        t.setFocusable(true);
        t.setOnClickListener(f);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, -2);
        p.topMargin = dp(10);
        to.addView(t, p);
        return t;
    }
}
