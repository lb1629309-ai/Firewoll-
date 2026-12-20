import threading
import time
from kivy.app import App
from kivy.uix.label import Label
from kivy.clock import Clock
from jnius import autoclass
from android.runnable import run_on_ui_thread

# आपके प्रोजेक्ट का मुख्य सर्वर शुरू करने के लिए
import main

WebView = autoclass('android.webkit.WebView')
WebViewClient = autoclass('android.webkit.WebViewClient')
activity = autoclass('org.kivy.android.PythonActivity').mActivity

def run_backend():
    # यदि आपकी main.py में कोई start या main फ़ंक्शन है, तो वह चलेगा
    if hasattr(main, 'main'):
        main.main()

class FirewallApp(App):
    def build(self):
        threading.Thread(target=run_backend, daemon=True).start()
        Clock.schedule_once(self.open_dashboard, 3)
        return Label(text="Enterprise Firewall v10 लोड हो रहा है...")

    @run_on_ui_thread
    def open_dashboard(self, *args):
        webview = WebView(activity)
        settings = webview.getSettings()
        settings.setJavaScriptEnabled(True)
        settings.setDomStorageEnabled(True)
        webview.setWebViewClient(WebViewClient())
        activity.setContentView(webview)
        # अपने डैशबोर्ड का पोर्ट यहाँ डालें (जैसे 8080 या 5000)
        webview.loadUrl('http://127.0.0.1:8080')

if __name__ == '__main__':
    FirewallApp().run()
