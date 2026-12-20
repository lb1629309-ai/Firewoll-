[app]
title = Enterprise Firewall
package.name = enterprisefirewall
package.domain = org.firewall
source.dir = .
source.include_exts = py,png,jpg,kv,atlas,db,html,css,js,json
source.main = app_launcher.py
version = 1.0
requirements = python3,kivy,pyjnius,sqlite3,requests
orientation = portrait
android.permissions = INTERNET,ACCESS_NETWORK_STATE,ACCESS_WIFI_STATE
android.api = 33
android.minapi = 21
android.archs = arm64-v8a
[buildozer]
log_level = 2
warn_on_root = 1
