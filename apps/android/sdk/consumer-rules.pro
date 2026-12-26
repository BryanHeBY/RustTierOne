# Native symbols and Rust callback lookups use these JVM names and signatures.
-keep class org.rusttier.android.RustTierHostedNative { *; }
-keep class org.rusttier.android.RustTierServiceForwardingNative { *; }
-keep class org.rusttier.android.HostedCallbackBridge { *; }
