import React, { useState, useEffect } from 'react';
import { StyleSheet, Text, View, TextInput, TouchableOpacity, SafeAreaView, ActivityIndicator, Keyboard, ScrollView } from 'react-native';
import { loadTensorflowModel } from 'react-native-fast-tflite';
import { Asset } from 'expo-asset';
import { extractFeatures } from './ml_engine';

export default function App() {
  const [model, setModel] = useState(null);
  const [smsText, setSmsText] = useState('');
  const [result, setResult] = useState(null);
  const [isScanning, setIsScanning] = useState(false);

  // Load the TFLite model when the app starts
  useEffect(() => {
    async function loadModel() {
      try {
        const asset = Asset.fromModule(require('./assets/phishguard.tflite'));
        await asset.downloadAsync();
        const modelUri = asset.localUri || asset.uri;
        console.log("Local model URI:", modelUri);

        const loadedModel = await loadTensorflowModel({ url: modelUri }, []);
        setModel(loadedModel);
        console.log("Model loaded successfully!");
      } catch (e) {
        console.error("Error loading model:", e);
      }
    }
    loadModel();
  }, []);

  const handleScan = async () => {
    if (!smsText.trim() || !model) return;
    
    setIsScanning(true);
    Keyboard.dismiss();

    try {
      // 1. Extract 19-dimensional features using our JS engine
      const features = extractFeatures(smsText);
      
      // 2. Run inference on the TFLite model
      // We pass the underlying ArrayBuffer of the Float32Array
      const outputBuffers = await model.run([features.buffer]);
      
      // 3. Extract the probability score from the output tensor
      // The output is an array of ArrayBuffers. We view the first one as a Float32Array.
      const outputArray = new Float32Array(outputBuffers[0]);
      const probability = outputArray[0]; 
      const score = Math.round(probability * 100);
      
      let verdict = "LEGITIMATE";
      let color = "#4ade80"; // Green
      
      if (score >= 75) {
        verdict = "PHISHING";
        color = "#ef4444"; // Red
      } else if (score >= 45) {
        verdict = "SUSPICIOUS";
        color = "#eab308"; // Yellow
      }
      
      // Generate AI explanation based on features
      const explanation = generateExplanation(features, verdict);

      setResult({ score, verdict, color, explanation });
    } catch (e) {
      console.error("Scan error:", e);
    } finally {
      setIsScanning(false);
    }
  };

  const generateExplanation = (features, verdict) => {
    const hasUrl = features[5] > 0;
    const suspiciousUrl = features[6] > 0;
    const phishingKeywords = features[8] > 0;
    const urgency = features[10] > 0;
    const sensitiveData = features[11] > 0;
    const impersonation = features[12] > 0;
    const amount = features[16] > 0;

    let reasons = [];
    if (impersonation) reasons.push("it claims to be from a well-known organization or government agency");
    if (urgency) reasons.push("it uses urgent language to pressure you into acting quickly");
    if (sensitiveData) reasons.push("it asks for sensitive personal or financial information");
    if (suspiciousUrl) reasons.push("it contains a suspicious or unverified web link");
    else if (hasUrl) reasons.push("it contains a web link that you should be careful clicking");
    if (phishingKeywords) reasons.push("it contains common scam keywords (like 'OTP', 'Blocked', 'Lottery')");
    if (amount) reasons.push("it mentions money, prizes, or transactions");

    if (verdict === "LEGITIMATE") {
      return "Hi there! I'm your PhishGuard AI. I analyzed this message and it looks perfectly safe to me. It doesn't contain any known phishing links or suspicious requests.";
    }

    if (reasons.length === 0) {
      return `Hi! I'm your PhishGuard AI. I flagged this as ${verdict.toLowerCase()} because of its overall structure and wording patterns which match known scams.`;
    }

    const reasonText = reasons.length === 1 ? reasons[0] : reasons.slice(0, -1).join(", ") + ", and " + reasons[reasons.length - 1];
    return `Hi! I'm your PhishGuard AI. I've flagged this message as ${verdict.toLowerCase()} because ${reasonText}. Please do not interact with it!`;
  };

  return (
    <SafeAreaView style={styles.container}>
      <ScrollView contentContainerStyle={styles.scrollContainer} keyboardShouldPersistTaps="handled">
        <View style={styles.header}>
          <Text style={styles.headerTitle}>🛡️ PhishGuard</Text>
          <Text style={styles.headerSubtitle}>On-Device AI Protection</Text>
        </View>

        <View style={styles.card}>
          <Text style={styles.label}>Test an SMS Message</Text>
          <TextInput
            style={styles.input}
            multiline
            placeholder="Paste a suspicious SMS here..."
            placeholderTextColor="#9ca3af"
            value={smsText}
            onChangeText={setSmsText}
          />

          <View style={styles.buttonRow}>
            <TouchableOpacity 
              style={[styles.button, styles.analyzeButton, !model && styles.buttonDisabled]} 
              onPress={handleScan}
              disabled={!model || isScanning}
            >
              {isScanning ? (
                <ActivityIndicator color="#fff" />
              ) : (
                <Text style={styles.buttonText}>
                  {model ? "Analyze Message" : "Loading..."}
                </Text>
              )}
            </TouchableOpacity>

            <TouchableOpacity 
              style={[styles.button, styles.clearButton]} 
              onPress={() => { setSmsText(''); setResult(null); }}
            >
              <Text style={styles.buttonText}>Clear</Text>
            </TouchableOpacity>
          </View>
        </View>

        {result && (
          <View style={[styles.resultCard, { borderColor: result.color }]}>
            <Text style={[styles.verdictText, { color: result.color }]}>
              {result.verdict}
            </Text>
            <View style={styles.scoreContainer}>
              <Text style={styles.scoreLabel}>Threat Score:</Text>
              <Text style={[styles.scoreValue, { color: result.color }]}>
                {result.score} / 100
              </Text>
            </View>

            <View style={styles.chatbotContainer}>
              <Text style={styles.chatbotTitle}>🤖 AI Analysis</Text>
              <Text style={styles.chatbotText}>{result.explanation}</Text>
            </View>

            {result.verdict === 'PHISHING' && (
              <Text style={styles.adviceText}>
                Do not click any links or share sensitive information.
              </Text>
            )}
          </View>
        )}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#0f172a', // Dark modern background
  },
  scrollContainer: {
    padding: 20,
    paddingBottom: 40,
  },
  header: {
    marginTop: 40,
    marginBottom: 30,
    alignItems: 'center',
  },
  headerTitle: {
    fontSize: 32,
    fontWeight: 'bold',
    color: '#f8fafc',
  },
  headerSubtitle: {
    fontSize: 16,
    color: '#94a3b8',
    marginTop: 5,
  },
  card: {
    backgroundColor: '#1e293b',
    borderRadius: 16,
    padding: 20,
    shadowColor: '#000',
    shadowOffset: { width: 0, height: 4 },
    shadowOpacity: 0.3,
    shadowRadius: 5,
    elevation: 8,
  },
  label: {
    color: '#f8fafc',
    fontSize: 16,
    fontWeight: '600',
    marginBottom: 10,
  },
  input: {
    backgroundColor: '#0f172a',
    color: '#f8fafc',
    borderRadius: 12,
    padding: 16,
    minHeight: 120,
    textAlignVertical: 'top',
    fontSize: 16,
    borderWidth: 1,
    borderColor: '#334155',
    marginBottom: 20,
  },
  buttonRow: {
    flexDirection: 'row',
    gap: 10,
  },
  button: {
    backgroundColor: '#3b82f6',
    borderRadius: 12,
    padding: 16,
    alignItems: 'center',
    justifyContent: 'center',
  },
  analyzeButton: {
    flex: 2,
  },
  clearButton: {
    flex: 1,
    backgroundColor: '#64748b',
  },
  buttonDisabled: {
    backgroundColor: '#475569',
  },
  buttonText: {
    color: '#ffffff',
    fontSize: 16,
    fontWeight: 'bold',
  },
  resultCard: {
    marginTop: 30,
    backgroundColor: '#1e293b',
    borderRadius: 16,
    padding: 24,
    borderWidth: 2,
    alignItems: 'center',
  },
  verdictText: {
    fontSize: 28,
    fontWeight: '900',
    marginBottom: 10,
    letterSpacing: 1,
  },
  scoreContainer: {
    flexDirection: 'row',
    alignItems: 'center',
    marginTop: 10,
    marginBottom: 20,
  },
  scoreLabel: {
    color: '#94a3b8',
    fontSize: 18,
    marginRight: 10,
  },
  scoreValue: {
    fontSize: 24,
    fontWeight: 'bold',
  },
  chatbotContainer: {
    backgroundColor: '#0f172a',
    borderRadius: 12,
    padding: 16,
    width: '100%',
    borderLeftWidth: 4,
    borderLeftColor: '#3b82f6',
    marginTop: 10,
  },
  chatbotTitle: {
    color: '#3b82f6',
    fontWeight: 'bold',
    fontSize: 16,
    marginBottom: 8,
  },
  chatbotText: {
    color: '#cbd5e1',
    fontSize: 15,
    lineHeight: 22,
  },
  adviceText: {
    color: '#ef4444',
    marginTop: 15,
    textAlign: 'center',
    fontWeight: 'bold',
  }
});
