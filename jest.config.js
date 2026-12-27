module.exports = {
  testEnvironment: 'node',
  moduleNameMapper: {
    '^expo-modules-core$': '<rootDir>/shims/expo-modules-core.js',
    '^react-native-get-random-values$': '<rootDir>/shims/get-random-values.js',
  },
  // tweetnacl reads Math.floor again and again: inside Jest's vm context that is slow.
  sandboxInjectedGlobals: ['Math'],
  // @noble/post-quantum and the newer @noble packages ship ES modules only.
  transformIgnorePatterns: ['/node_modules/(?!@noble/)'],
};
