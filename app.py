# import streamlit as st
# import pandas as pd
# import joblib
# import numpy as np
# import plotly.express as px
# import tensorflow as tf
# # --- 1. CONFIGURATION & LOADING ---
# st.set_page_config(page_title="AI Intrusion Detection System", layout="wide")

# @st.cache_resource
# def load_resources():
#     model = tf.keras.models.load_model('ids_sequential_model.h5')
#     scaler = joblib.load('ids_scaler.pkl')
#     le = joblib.load('ids_label_encoder.pkl')
#     return model, scaler, le

# try:
#     model, scaler, le = load_resources()
# except Exception as e:
#     st.error(f"Error loading model files: {e}")
#     st.stop()

# def predict_intrusion(data_df, threshold=0.70):
#     # Ensure correct columns
#     feature_cols = [
#         'Dst Port', 'Flow Duration', 'TotLen Fwd Pkts', 'Flow IAT Max', 
#         'Init Fwd Win Byts', 'Init Bwd Win Byts', 'Fwd Pkt Len Max', 'Protocol'
#     ]
#     df = data_df[feature_cols].copy()
    
#     # Scale and Predict
#     X_scaled = scaler.transform(df)
#     probs = model.predict_proba(X_scaled)
#     results = []
#     for p in probs:
#         idx = np.argmax(p)
#         conf = p[idx]
#         label = le.inverse_transform([idx])[0]
        
#         # Apply Logic Filter
#         if label.lower() != 'benign' and conf < threshold:
#             label = "Low Confidence/Uncertain"
        
#         results.append({"Classification": label, "Confidence": conf})
    
#     return pd.DataFrame(results)

# # --- 2. SIDEBAR INPUTS ---
# st.sidebar.header("🛡️ IDS Settings")
# alert_threshold = st.sidebar.slider("Alert Confidence Threshold", 0.0, 1.0, 0.70)

# # --- 3. MAIN INTERFACE ---
# st.title("🛡️ AI Network Intrusion Detector")
# st.markdown("Monitor network flows and detect malicious patterns in real-time.")

# tab1, tab2 = st.tabs(["Manual Inspection", "Batch Log Analysis"])

# with tab1:
#     st.subheader("Manual Packet Entry")
#     col1, col2 = st.columns(2)
    
#     with col1:
#         dst_port = st.number_input("Destination Port", 0, 65535, 80)
#         flow_dur = st.number_input("Flow Duration", 0, 10000000, 1200)
#         fwd_pkts = st.number_input("Total Length Fwd Pkts", 0, 10000000, 8000000)
#         iat_max = st.number_input("Flow IAT Max", 0, 1000000, 20)
        
#     with col2:
#         init_fwd = st.number_input("Init Fwd Win Byts", 0, 65535, 255)
#         init_bwd = st.number_input("Init Bwd Win Byts", 0, 65535, 0)
#         pkt_len = st.number_input("Fwd Pkt Len Max", 0, 2000, 1460)
#         proto = st.selectbox("Protocol", options=[6, 17], format_func=lambda x: "TCP (6)" if x==6 else "UDP (17)")

#     if st.button("Analyze Traffic"):
#         input_data = pd.DataFrame([{
#             'Dst Port': dst_port, 'Flow Duration': flow_dur, 'TotLen Fwd Pkts': fwd_pkts,
#             'Flow IAT Max': iat_max, 'Init Fwd Win Byts': init_fwd, 
#             'Init Bwd Win Byts': init_bwd, 'Fwd Pkt Len Max': pkt_len, 'Protocol': proto
#         }])
        
#         res = predict_intrusion(input_data, alert_threshold)
#         label = res['Classification'].iloc[0]
#         conf = res['Confidence'].iloc[0]
#         st.divider()
#         # Result Display
#         is_safe = "benign" in label.lower() or "uncertain" in label.lower()
#         st.divider()
#         #     st.success(f"### Result: {label}")
#         #     st.info(f"Confidence: {conf:.2%}")
#         # else:
#         #     st.error(f"### ALERT: {label} DETECTED")
#         #     st.warning(f"Confidence: {conf:.2%}")
#         if is_safe:
#             # 🟢 THE SAFE PATH
#             st.success("### ✅ NOT AN ATTACK")
            
#             # Show the specific reason/label below the main status
#             if "uncertain" in label.lower():
#                 st.info(f"**Note:** Analysis is inconclusive ({label}), but no confirmed threat was found.")
#             else:
#                 st.info(f"**Detail:** System classified this as {label}.")
                
#             st.write(f"Confidence Level: **{conf:.2%}**")

#         else:
#             # 🔴 THE ATTACK PATH
#             st.error(f"### 🚨 ATTACK DETECTED: {label.upper()}")
            
#             st.warning(f"**Warning:** High-risk patterns matching {label} were identified.")
#             st.write(f"Confidence Level: **{conf:.2%}**")
            
#             # Optional: Add a call to action
#             st.button("Click to Generate Incident Report", type="secondary")    

# with tab2:
#     st.subheader("Upload Traffic Logs")
#     uploaded_file = st.file_uploader("Upload CSV", type="csv")
    
#     if uploaded_file:
#         df_log = pd.read_csv(uploaded_file)
#         if st.button("Process Batch"):
#             results_df = predict_intrusion(df_log, alert_threshold)
#             final_df = pd.concat([df_log, results_df], axis=1)
            
#             st.dataframe(final_df.style.applymap(
#                 lambda x: 'background-color: #ff4b4b' if x not in ['Benign', 'Low Confidence/Uncertain'] else '',
#                 subset=['Classification']
#             ))
            
#             # Visualization
#             fig = px.pie(final_df, names='Classification', title='Traffic Composition')
#             st.plotly_chart(fig)




import streamlit as st
import pandas as pd
import joblib
import numpy as np
import plotly.express as px
import tensorflow as tf  # Added for the Sequential model

# --- 1. CONFIGURATION & LOADING ---
st.set_page_config(page_title="AI Intrusion Detection System", layout="wide")

@st.cache_resource
def load_resources():
    # FIX: Use TensorFlow to load the .h5 model file
    model = tf.keras.models.load_model('ids_sequential_model.h5')
    scaler = joblib.load('ids_scaler.pkl')
    le = joblib.load('ids_label_encoder.pkl')
    return model, scaler, le

try:
    model, scaler, le = load_resources()
except Exception as e:
    st.error(f"Error loading model files: {e}")
    st.info("Ensure 'ids_sequential_model.h5' exists and was saved using model.save()")
    st.stop()

def predict_intrusion(data_df, threshold=0.70):
    feature_cols = [
        'Dst Port', 'Flow Duration', 'TotLen Fwd Pkts', 'Flow IAT Max', 
        'Init Fwd Win Byts', 'Init Bwd Win Byts', 'Fwd Pkt Len Max', 'Protocol'
    ]
    
    # Pre-process
    df = data_df[feature_cols].copy()
    X_scaled = scaler.transform(df)
    
    # FIX: Sequential models use .predict() which returns probabilities
    probs = model.predict(X_scaled, verbose=0)
    
    results = []
    for p in probs:
        idx = np.argmax(p)
        conf = float(p[idx]) # Ensure it's a standard float
        label = le.inverse_transform([idx])[0]
        
        # Apply Logic Filter
        if label.lower() != 'benign' and conf < threshold:
            label = "Low Confidence/Uncertain"
        
        results.append({"Classification": label, "Confidence": conf})
    
    return pd.DataFrame(results)

# --- 2. SIDEBAR INPUTS ---
st.sidebar.header("🛡️ IDS Settings")
alert_threshold = st.sidebar.slider("Alert Confidence Threshold", 0.0, 1.0, 0.70)

# --- 3. MAIN INTERFACE ---
st.title("🛡️ AI Network Intrusion Detector")
st.markdown("Monitor network flows and detect malicious patterns in real-time using Deep Learning.")

tab1, tab2 = st.tabs(["Manual Inspection", "Batch Log Analysis"])

with tab1:
    st.subheader("Manual Packet Entry")
    col1, col2 = st.columns(2)
    
    with col1:
        dst_port = st.number_input("Destination Port", 0, 65535, 80)
        flow_dur = st.number_input("Flow Duration", 0, 10000000, 1200)
        fwd_pkts = st.number_input("Total Length Fwd Pkts", 0, 10000000, 8000000)
        iat_max = st.number_input("Flow IAT Max", 0, 1000000, 20)
        
    with col2:
        init_fwd = st.number_input("Init Fwd Win Byts", 0, 65535, 255)
        init_bwd = st.number_input("Init Bwd Win Byts", 0, 65535, 0)
        pkt_len = st.number_input("Fwd Pkt Len Max", 0, 2000, 1460)
        proto = st.selectbox("Protocol", options=[6, 17], format_func=lambda x: "TCP (6)" if x==6 else "UDP (17)")

    if st.button("Analyze Traffic", use_container_width=True):
        input_data = pd.DataFrame([{
            'Dst Port': dst_port, 'Flow Duration': flow_dur, 'TotLen Fwd Pkts': fwd_pkts,
            'Flow IAT Max': iat_max, 'Init Fwd Win Byts': init_fwd, 
            'Init Bwd Win Byts': init_bwd, 'Fwd Pkt Len Max': pkt_len, 'Protocol': proto
        }])
        
        res = predict_intrusion(input_data, alert_threshold)
        label = res['Classification'].iloc[0]
        conf = res['Confidence'].iloc[0]
        
        st.divider()
        is_safe = "benign" in label.lower() or "uncertain" in label.lower()

        if is_safe:
            st.success("### ✅ NOT AN ATTACK")
            if "uncertain" in label.lower():
                st.info(f"**Note:** Analysis is inconclusive ({label}), but no confirmed threat was found.")
            else:
                st.info(f"**Detail:** System classified this as {label}.")
            st.write(f"Confidence Level: **{conf:.2%}**")
        else:
            st.error(f"### 🚨 ATTACK DETECTED: {label.upper()}")
            st.warning(f"**Warning:** High-risk patterns matching {label} were identified.")
            st.write(f"Confidence Level: **{conf:.2%}**")
            st.button("Generate Incident Report", type="secondary")    

with tab2:
    st.subheader("Upload Traffic Logs")
    uploaded_file = st.file_uploader("Upload CSV for Analysis", type="csv")
    
    if uploaded_file:
        df_log = pd.read_csv(uploaded_file)
        if st.button("Process Batch Analysis"):
            with st.spinner("Analyzing traffic logs..."):
                results_df = predict_intrusion(df_log, alert_threshold)
                final_df = pd.concat([df_log, results_df], axis=1)
                
                # Apply conditional formatting to the results
                def color_label(val):
                    color = '#ff4b4b' if val not in ['Benign', 'Low Confidence/Uncertain'] else ''
                    return f'background-color: {color}'

                st.dataframe(final_df.style.applymap(color_label, subset=['Classification']))
                
                # Visualization
                col_c1, col_c2 = st.columns([2, 1])
                with col_c1:
                    fig = px.pie(final_df, names='Classification', title='Traffic Composition Summary')
                    st.plotly_chart(fig, use_container_width=True)
                with col_c2:
                    st.metric("Total Threats Detected", len(final_df[~final_df['Classification'].str.contains('Benign|Uncertain', case=False)]))