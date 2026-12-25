-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Model & data SecAuditM3
-keep class com.mastiwul.secaudit.model.** { *; }

# OkHttp
-dontwarn okhttp3.**
-dontwarn okio.**
-keepnames class okhttp3.internal.publicsuffix.PublicSuffixDatabase

# AndroidX Security Crypto / Tink & ErrorProne annotations (fix R8 missing class)
-dontwarn com.google.errorprone.annotations.**
-dontwarn javax.annotation.**
-dontwarn org.checkerframework.**
-keep class com.google.crypto.tink.** { *; }

# Hapus Log.d / Log.v di versi Release
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
}
