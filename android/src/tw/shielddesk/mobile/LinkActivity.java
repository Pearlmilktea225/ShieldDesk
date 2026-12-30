package tw.shielddesk.mobile;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;

public class LinkActivity extends Activity {
    private Ui ui;
    private String text = "";
    private int turn;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (b != null) text = b.getString("text", "");
        else take(getIntent());
        ui = new Ui(this);
        run();
    }

    @Override
    protected void onNewIntent(Intent i) {
        super.onNewIntent(i);
        take(i);
        run();
    }

    @Override
    protected void onSaveInstanceState(Bundle b) {
        super.onSaveInstanceState(b);
        b.putString("text", text);
    }

    private void take(Intent i) {
        CharSequence s = i.getCharSequenceExtra(Intent.EXTRA_TEXT);
        text = s == null ? "" : s.toString();
        if (text.length() > 4000) text = text.substring(0, 4000);
    }

    private void run() {
        final int me = ++turn;
        final String url = Links.find(text);
        if (url == null) {
            draw(null, text.trim().isEmpty() ? "" : "這段文字裡沒有網址。", false);
            return;
        }
        final Links.Result r = Links.inspect(url);
        if (r.error != null) {
            draw(null, r.error, false);
            return;
        }
        draw(r, null, true);
        new Thread(new Runnable() {
            @Override
            public void run() {
                final Links.Result full = Links.inspect(url);
                Links.lookup(full);
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        if (me == turn && !isDestroyed()) draw(full, null, false);
                    }
                });
            }
        }).start();
    }

    private void draw(Links.Result r, String message, boolean waiting) {
        ui.page.removeAllViews();
        ui.text(ui.page, "網址檢查", 22, ui.ink, true);
        ui.text(ui.page, "在 LINE 或簡訊長按訊息，選「分享」再選「檢查網址」，也可以直接貼在這裡。只會送出網站名稱查詢，不會打開網站。", 14, ui.sub, false).setPadding(0, ui.dp(4), 0, ui.dp(14));
        final EditText e = new EditText(this);
        e.setId(View.generateViewId());
        e.setText(text);
        e.setHint("貼上網址或整段訊息");
        e.setTextSize(16);
        e.setTextColor(ui.ink);
        e.setHintTextColor(ui.sub);
        e.setMaxLines(6);
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_VARIATION_URI);
        ui.page.addView(e, new LinearLayout.LayoutParams(-1, -2));
        ui.button(ui.page, "檢查", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                text = e.getText().toString();
                run();
            }
        });
        if (message != null && !message.isEmpty()) ui.text(ui.page, message, 15, ui.amber, false).setPadding(0, ui.dp(20), 0, 0);
        if (r == null) return;
        String title = r.level == 2 ? "不要打開" : waiting ? "檢查中" : r.level == 1 ? "先確認再打開" : "沒有發現異常";
        ui.text(ui.page, title, 22, r.level == 2 ? ui.red : waiting ? ui.sub : r.level == 1 ? ui.amber : ui.green, true).setPadding(0, ui.dp(24), 0, ui.dp(2));
        ui.text(ui.page, "真正的網站：" + r.main, 16, ui.ink, false).setPadding(0, 0, 0, ui.dp(12));
        ui.rule();
        for (String[] n : r.notes) ui.row(n[1], n[0].equals("2") ? "危險" : n[0].equals("1") ? "留意" : "正常", n[0].equals("2") ? ui.red : n[0].equals("1") ? ui.amber : ui.green, n[2]);
        if (!waiting) ui.text(ui.page, "新的詐騙網站可能還沒列入名單。登入和付款請從官方 App 進入。", 13, ui.sub, false).setPadding(0, ui.dp(12), 0, 0);
    }
}
