# net.i2p.crypto:eddsa names a JDK-only class in a branch Wasla never takes (a key that isn't its own type).
-dontwarn sun.security.x509.X509Key
# BouncyCastle (X-Wing): its JCA provider classes name JDK-only APIs Wasla never reaches.
-dontwarn org.bouncycastle.**
