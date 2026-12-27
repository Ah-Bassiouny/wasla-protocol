Pod::Spec.new do |s|
  s.name           = 'WaslaCrypto'
  s.version        = '1.0.0'
  s.summary        = 'Wasla: AES-256-GCM for media stored on the phone'
  s.description    = 'Encrypts photos and voice notes at rest with CryptoKit, off the main thread.'
  s.license        = 'UNLICENSED'
  s.author         = 'Wasla'
  s.homepage       = 'https://waslachat.app'
  s.platforms      = { :ios => '15.1' }
  s.swift_version  = '5.9'
  s.source         = { git: '' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'
  s.frameworks = 'CryptoKit'

  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
  s.source_files = '**/*.{h,m,swift}'
end
