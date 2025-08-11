import streamlit as st
from streamlit_lottie import st_lottie
import json
from json import JSONDecodeError
import time
import plotly.graph_objects as go
from detector import detect_patterns, calculate_severity_and_tier
import os

# Set page config for better appearance
st.set_page_config(
    page_title="VULNERACHECK - Script Integrity Analysis",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Load animations (you'll need to replace these with your own Lottie files or use URLs)
def load_lottie_file(filepath: str):
    """Load Lottie file with multiple fallback options."""
    paths_to_try = [
        filepath,  # Original path
        os.path.join("assets", filepath),  # Common alternative
        os.path.join(os.path.dirname(__file__), filepath)  # Absolute path
    ]
    
    for path in paths_to_try:
        try:
            with open(path, "r", encoding='utf-8') as f:
                return json.load(f)
        except (FileNotFoundError, JSONDecodeError):
            continue
    
    print(f"Failed to load Lottie file after trying {len(paths_to_try)} paths")
    return None

# Custom CSS for animations and styling
def local_css(file_name):
    """Load and apply local CSS file."""
    try:
        file_path = os.path.join(os.path.dirname(__file__), file_name)
        with open(file_path, encoding='utf-8') as f:
            st.markdown(f"<style>{f.read()}</style>", unsafe_allow_html=True)
    except Exception as e:
        st.error(f"Failed to load CSS: {str(e)}")

# Load custom CSS
local_css("styles.css")  # You'll need to create this file



# Create a gauge meter for severity
def create_gauge(severity):
    """Create a Plotly gauge chart with colored labels and proper validation"""
    # Define colors and labels
    colors = ["#00FF00", "#FFFF00", "#FFA500", "#FF0000"]  # Green, Yellow, Orange, Red
    labels = ["Low", "Medium", "High", "Critical"]
    background_color = "#2C2C2C"  # Dark gray background
    
    # Input validation
    try:
        severity = float(severity)
        severity = max(0, min(3, severity))  # Clamp between 0-3
        severity_level = int(round(severity))
    except (TypeError, ValueError):
        severity = 0
        severity_level = 0
    
    # Create gauge with colored labels
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=severity,
        domain={'x': [0, 1], 'y': [0, 1]},
        title={'text': "THREAT LEVEL", 'font': {'size': 24, 'color': 'white'}},
        number={'font': {'color': 'white'}},
        gauge={
            'axis': {
                'range': [0, 3],
                'tickvals': [0.5, 1.5, 2.5, 3],  # Position ticks between segments
                'ticktext': [f'<span style="color:{colors[i]}">{labels[i]}</span>' 
                            for i in range(4)],
                'tickwidth': 1,
                'tickcolor': "white",
                'tickfont': {'size': 12},
            },
            'bar': {'color': colors[severity_level]},
            'bgcolor': background_color,
            'borderwidth': 2,
            'bordercolor': "gray",
            'steps': [
                {'range': [0, 1], 'color': background_color},
                {'range': [1, 2], 'color': background_color},
                {'range': [2, 3], 'color': background_color}
            ],
            'threshold': {
                'line': {'color': "white", 'width': 4},
                'thickness': 0.75,
                'value': severity
            }
        }
    ))
    
    # Add colored severity label annotation
    fig.add_annotation(
        x=0.5,
        y=0.5,
        text=f'<b style="color:{colors[severity_level]}"></br>{labels[severity_level]}</b>',
        showarrow=False,
        font=dict(size=20),
        xanchor='center'
    )
    
    # Update layout with dark theme
    fig.update_layout(
        height=350,
        paper_bgcolor=background_color,
        plot_bgcolor=background_color,
        margin=dict(l=50, r=50, b=50, t=80),
        font=dict(color="white", family="Arial")
    )
    
    return fig


# Animated header
def animated_header():
    col1, col2 = st.columns([3, 1])
    with col1:
        st.markdown("""
        <div class="header-container">
            <h1 class="glow" style="text-align: left;">VULNERACHECK</h1>
            <p class="subheader" style="text-align: left;">Script Integrity Analysis Tool</p>
        </div>
        """, unsafe_allow_html=True)
    with col2:
        # Placeholder for a shield animation - replace with your Lottie file
        st_lottie(load_lottie_file("shield_animation.json"), height=150, key="shield")

def user_input():
    with st.expander("", expanded=True):  # Empty string will remove the default title
        # Custom header for "Upload or Paste Script"
        st.markdown("""
        <div class="fade-in">
            <h2 style="font-size: 28px; color: #FFFFFF;">📁 Upload or Paste Script</h2>
        </div>
        """, unsafe_allow_html=True)

        col1, col2 = st.columns(2)
        with col1:
            uploaded_file = st.file_uploader(
                "Choose a file", 
                type=["txt", "js", "sql", "sh"],
                key="file_uploader",
                help="Upload your script file for analysis"
            )
        with col2:
            if uploaded_file:
                script = uploaded_file.read().decode("utf-8")
                st.success("File uploaded successfully!")
                return script
            else:
                script = st.text_area(
                    "Or paste your script here", 
                    height=200,
                    placeholder="Paste your script content here...",
                    help="Directly paste your script for analysis"
                )
                return script if script else None

        # Format this to be consistent with Detection Results
        st.markdown("""
        <div class="fade-in">
            <h2 style="font-size: 28px; color: #FFFFFF;">📁 Upload or Paste Script</h2>
        </div>
        """, unsafe_allow_html=True)

def display_results(matches, severity, tier):
    with st.spinner("Analyzing results..."):
        time.sleep(1)
    
    st.markdown("---")
    st.plotly_chart(create_gauge(severity), use_container_width=True)

    with st.container():
        st.markdown("""
        <div class="fade-in">
            <h2 style="font-size: 28px; color: #FFFFFF;">🔍 Detection Results</h2>
        </div>
        """, unsafe_allow_html=True)
        
        if matches:
            st.markdown(f"<div class='bounce' style='color:red;font-size:22px; font-weight: bold;'>🚨 Detected {len(matches)} suspicious patterns</div>", unsafe_allow_html=True)
            
            with st.expander("View Detected Patterns", expanded=True):
                for i, (mtype, pattern) in enumerate(matches):
                    st.markdown(f"""
                    <div class="slide-in" style="animation-delay:{i*0.1}s">
                        <div class="pattern-card" style="background-color:#2C2C2C; padding: 10px; margin-bottom: 5px;">
                            <span class="pattern-type" style="font-weight: bold;">{mtype}</span>
                            <span class="pattern-content">{pattern}</span>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
        else:
            st.markdown("""
            <div class="fade-in">
                <div class="success-card">
                    <h3>✅ No dangerous patterns detected</h3>
                    <p>Your script appears to be clean!</p>
                </div>
            </div>
            """, unsafe_allow_html=True)
    
    # Severity explanation with color coding
    severity_colors = {0: "#00FF00", 1: "#FFFF00", 2: "#FFA500", 3: "#FF0000"}
    severity_labels = {0: "Low", 1: "Medium", 2: "High", 3: "Critical"}
    
    st.markdown(f"""
    <div class="severity-box" style="border-left: 5px solid {severity_colors[severity]};">
        <h3>Severity Assessment</h3>
        <p><strong>Level:</strong> <span style="color:{severity_colors[severity]}">{severity} - {severity_labels[severity]}</span></p>
        <p><strong>Classification:</strong> {tier}</p>
    </div>
    """, unsafe_allow_html=True)

def main():
    animated_header()
    
    script = user_input()
    if script:
        matches, found_types = detect_patterns(script)
        severity, tier = calculate_severity_and_tier(found_types)
        display_results(matches, severity, tier)
        
        # Add a confetti animation for clean scripts
        if severity == 0:
            st.balloons()

if __name__ == "__main__":
    main()

