package org.portkit.template;

import android.app.Activity;
import android.view.Window;
import android.view.WindowManager;
import android.os.Build;
import android.view.Display;

public final class DisplayModeHelper {
  private DisplayModeHelper() {}
  public static void keepAwake(Activity activity) {
    Window window = activity.getWindow();
    window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
  }
  public static int preferredDisplayModeId(Activity activity) {
    if (Build.VERSION.SDK_INT < 23) return 0;
    Display display = Build.VERSION.SDK_INT >= 30 ? activity.getDisplay()
        : activity.getWindowManager().getDefaultDisplay();
    if (display == null) return 0;
    Display.Mode best = display.getMode();
    for (Display.Mode mode : display.getSupportedModes()) {
      if (mode.getRefreshRate() >= 59.0f && mode.getRefreshRate() < best.getRefreshRate()) best = mode;
    }
    return best.getModeId();
  }
  public static void request60Hz(Activity activity) {
    Window window = activity.getWindow();
    WindowManager.LayoutParams params = window.getAttributes();
    params.preferredRefreshRate = 60.0f;
    window.setAttributes(params);
  }
}
