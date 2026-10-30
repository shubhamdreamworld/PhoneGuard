# kotlinx.serialization
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** { *** Companion; }
-keepclasseswithmembers class kotlinx.serialization.json.** { kotlinx.serialization.KSerializer serializer(...); }
-keep,includedescriptorclasses class com.biofield.securitymanager.**$$serializer { *; }
-keepclassmembers class com.biofield.securitymanager.** { *** Companion; }
-keepclasseswithmembers class com.biofield.securitymanager.** { kotlinx.serialization.KSerializer serializer(...); }
