import numpy as np
import tensorflow as tf
import os
import sys

# Add the parent directory to the path so we can import ml_engine
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml_engine import WEIGHTS, BIAS

def create_and_export_model():
    print("🚀 Starting TFLite Model Export...")
    
    # 1. Define a very simple Neural Network that perfectly mimics our Logistic Regression.
    # It has 19 inputs (our features) and 1 output (the threat probability).
    model = tf.keras.Sequential([
        tf.keras.layers.Dense(
            1, 
            activation='sigmoid', 
            input_shape=(19,), 
            name="phishing_logistic_regression"
        )
    ])

    # 2. Inject our hardcoded weights directly into the neural network!
    # Keras expects weights in a specific shape: (input_dim, output_dim) and (output_dim,) for bias
    keras_weights = WEIGHTS.reshape(19, 1)
    
    # We must also account for the scaling factor (3.5) we used in the original sigmoid function
    # In ml_engine.py: prob = sigmoid((raw_score + BIAS) * 3.5)
    # So we multiply weights and bias by 3.5 to bake it directly into the model.
    keras_weights = keras_weights * 3.5
    keras_bias = np.array([BIAS * 3.5], dtype=np.float32)

    model.layers[0].set_weights([keras_weights, keras_bias])
    print("✅ Successfully injected weights into the Keras model.")

    # 3. Test the Keras model to make sure it works
    test_features = np.zeros((1, 19)) # Dummy input
    test_prediction = model.predict(test_features, verbose=0)
    print(f"✅ Test Prediction (All Zeros): {test_prediction[0][0]:.4f}")

    # 4. Convert the model to TensorFlow Lite (TFLite)
    # This is the magic step that makes the model runnable on Android/iOS natively!
    converter = tf.lite.TFLiteConverter.from_keras_model(model)
    tflite_model = converter.convert()

    # 5. Save the .tflite file
    output_path = "phishguard.tflite"
    with open(output_path, "wb") as f:
        f.write(tflite_model)
    
    print(f"🎉 Success! Exported mobile-ready model to: {output_path}")
    print(f"📊 Model Size: {len(tflite_model)} bytes (Extremely small and fast!)")

if __name__ == "__main__":
    create_and_export_model()
