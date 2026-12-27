// The app's native module (Kotlin / Swift) isn't here: every function falls back to JavaScript,
// which the app checks the native answers against.
module.exports = { requireOptionalNativeModule: () => null };
