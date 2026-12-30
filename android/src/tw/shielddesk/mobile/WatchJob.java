package tw.shielddesk.mobile;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class WatchJob extends JobService {
    static void schedule(Context c) {
        JobScheduler s = (JobScheduler) c.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        for (JobInfo j : s.getAllPendingJobs()) if (j.getId() == 1) return;
        s.schedule(new JobInfo.Builder(1, new ComponentName(c, WatchJob.class)).setPeriodic(15 * 60 * 1000L).setPersisted(true).build());
    }

    static synchronized void remember(Context c, List<Apps.Item> list, boolean tell) {
        SharedPreferences p = c.getSharedPreferences("seen", MODE_PRIVATE);
        Set<String> old = p.getStringSet("apps", null), now = new HashSet<>();
        for (Apps.Item i : list) {
            String k = i.id + "|" + i.level + "|" + i.why.hashCode();
            now.add(k);
            if (tell && old != null && i.level > 0 && !old.contains(k)) notify(c, i);
        }
        p.edit().putStringSet("apps", now).apply();
    }

    private static void notify(Context c, Apps.Item i) {
        NotificationManager m = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
        try {
            Class<?> k = Class.forName("android.app.NotificationChannel");
            Object ch = k.getConstructor(String.class, CharSequence.class, int.class).newInstance("apps", "可疑 App 警告", 4);
            NotificationManager.class.getMethod("createNotificationChannel", k).invoke(m, ch);
            PendingIntent open = PendingIntent.getActivity(c, 0, new Intent(c, MainActivity.class), 0x04000000);
            Notification.Builder b = Notification.Builder.class.getConstructor(Context.class, String.class).newInstance(c, "apps");
            m.notify(i.id.hashCode(), b.setSmallIcon(R.drawable.mark).setContentTitle((i.level == 2 ? "可疑 App：" : "來源不明的 App：") + i.name)
                    .setContentText(i.why.replace("\n", "，")).setStyle(new Notification.BigTextStyle().bigText(i.why)).setContentIntent(open).setAutoCancel(true).build());
        } catch (ReflectiveOperationException e) {
            android.util.Log.w("ShieldDesk", e);
        }
    }

    @Override
    public boolean onStartJob(final JobParameters p) {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    remember(WatchJob.this, Apps.scan(WatchJob.this), true);
                } catch (RuntimeException e) {
                    android.util.Log.w("ShieldDesk", e);
                }
                jobFinished(p, false);
            }
        }).start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters p) {
        return true;
    }
}
