# Keep all Tauri / Wry JNI bridge classes and plugin reflection targets intact
-keep class com.byakko.sentinel.** { *; }
-keep class app.tauri.** { *; }
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
