const { getDefaultConfig } = require('expo/metro-config');

const config = getDefaultConfig(__dirname);

// Add the tflite extension so Metro bundler knows how to handle our model file
config.resolver.assetExts.push('tflite');

module.exports = config;
