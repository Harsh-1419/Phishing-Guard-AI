import streamlit as st
import pandas as pd
import re
import sqlite3
import hashlib
from datetime import datetime
from sklearn.tree import DecisionTreeClassifier
import time
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

# ==========================================
# PAGE CONFIGURATION
# ==========================================
st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide"
)

# ==========================================
# MULTI-USER DATABASE LOGIC (BACKEND)
# ==========================================
def make_hashes(password):
    return hashlib.sha256(str.encode(password)).hexdigest()

def check_hashes(password, hashed_text):
    if make_hashes(password) == hashed_text:
        return True
    return False

def init_db():
    conn = sqlite3.connect('phishing_app_data.db')
    c = conn.cursor()
    # Users table
    c.execute('''CREATE TABLE IF NOT EXISTS users 
                 (username TEXT PRIMARY KEY, password TEXT)''')
    # History table (Linked to username)
    c.execute('''CREATE TABLE IF NOT EXISTS history 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                 username TEXT, url TEXT, verdict TEXT, timestamp TEXT,
                 FOREIGN KEY(username) REFERENCES users(username))''')
    conn.commit()
    conn.close()

def add_user(username, password):
    conn = sqlite3.connect('phishing_app_data.db')
    c = conn.cursor()
    try:
        c.execute("INSERT INTO users (username, password) VALUES (?, ?)", (username, password))
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False # User already exists
    finally:
        conn.close()

def login_user(username, password):
    conn = sqlite3.connect('phishing_app_data.db')
    c = conn.cursor()
    c.execute("SELECT password FROM users WHERE username = ?", (username,))
    data = c.fetchone()
    conn.close()
    if data:
        return check_hashes(password, data[0])
    return False

def save_to_db(username, url, verdict):
    conn = sqlite3.connect('phishing_app_data.db')
    c = conn.cursor()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute("INSERT INTO history (username, url, verdict, timestamp) VALUES (?, ?, ?, ?)", 
              (username, url, verdict, now))
    conn.commit()
    conn.close()

def get_user_history(username):
    conn = sqlite3.connect('phishing_app_data.db')
    df_history = pd.read_sql_query("SELECT url, verdict, timestamp FROM history WHERE username = ? ORDER BY id DESC", 
                                   conn, params=(username,))
    conn.close()
    return df_history

def get_all_users():
    conn = sqlite3.connect('phishing_app_data.db')
    df_users = pd.read_sql_query("SELECT username FROM users", conn)
    conn.close()
    return df_users

def get_all_history():
    conn = sqlite3.connect('phishing_app_data.db')
    df_history = pd.read_sql_query("SELECT * FROM history ORDER BY id DESC", conn)
    conn.close()
    return df_history 

def check_previous_scan(url):
    conn = sqlite3.connect('phishing_app_data.db')
    c = conn.cursor()
    # Search the history table for this exact URL. Get the most recent one.
    c.execute("SELECT username, timestamp, verdict FROM history WHERE url = ? ORDER BY id DESC LIMIT 1", (url,))
    data = c.fetchone()
    conn.close()
    return data # Returns the past scan details, or 'None' if it is a brand new URL

def delete_user(user_to_delete):
    conn = sqlite3.connect('phishing_app_data.db')
    c = conn.cursor()
    c.execute("DELETE FROM users WHERE username = ?", (user_to_delete,))
    
    conn.commit()
    conn.close()

# ==========================================
# AI MACHINE LEARNING MODEL
# ==========================================
@st.cache_data
def train_model():
    try:
        df = pd.read_csv('my_links.csv')
        df['url_length'] = df['url'].apply(len)
        df['has_at_symbol'] = df['url'].apply(lambda x: 1 if '@' in x else 0)
        df['dot_count'] = df['url'].apply(lambda x: x.count('.'))
        df['has_ip'] = df['url'].apply(lambda x: 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', x) else 0)
        
        X = df[['url_length', 'has_at_symbol', 'dot_count', 'has_ip']]
        y = df['label']
        
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        model = DecisionTreeClassifier()
        model.fit(X_train, y_train)
        predictions = model.predict(X_test)
        accuracy = accuracy_score(y_test, predictions) * 100
        return model, accuracy
    except FileNotFoundError:
        st.error("Dataset 'my_links.csv' not found! Please ensure it is in the same folder.")
        return None, 0.0

# ==========================================
# SESSION STATE MANAGEMENT
# ==========================================
if 'logged_in' not in st.session_state:
    st.session_state['logged_in'] = False
if 'username' not in st.session_state:
    st.session_state['username'] = ''

# Initialize Database and Model
init_db()
clf, model_accuracy = train_model()

# ==========================================
# APPLICATION ROUTING
# ==========================================

if not st.session_state['logged_in']:
    st.title("🛡️ PhishGuard AI Portal")
    st.markdown("---")
    
    # Create 3 columns: Left Space, Center Content, Right Space
    # The middle column gets a weight of '2', making it nice and compact
    left_spacer, center_col, right_spacer = st.columns([1, 2, 1])

    with center_col:
        choice = st.selectbox("Welcome. Please select an option:", ["Login", "Sign Up"])

        if choice == "Login":
            st.subheader("Login to your Account")
            username = st.text_input("Username")
            password = st.text_input("Password", type='password')
            
            if st.button("Login", use_container_width=True):
                if login_user(username, password):
                    st.success(f"Logged In as {username}")
                    st.session_state['logged_in'] = True
                    st.session_state['username'] = username
                    st.rerun()
                else:
                    st.error("Incorrect Username or Password")

        elif choice == "Sign Up":
            st.subheader("Create a New Account")
            new_user = st.text_input("Username")
            new_password = st.text_input("Password", type='password', help="Must be at least 6 characters.")
            confirm_password = st.text_input("Confirm Password", type='password')
            
            if st.button("Signup", use_container_width=True):
                if new_user == '' or new_password == '':
                    st.warning("Fields cannot be empty!")
                elif len(new_password) < 6:
                    st.warning("⚠️ Password must be at least 6 characters long!")
                elif new_password != confirm_password:
                    st.error("🚨 Passwords do not match! Please try again.")
                else:
                    hashed_new_password = make_hashes(new_password)
                    if add_user(new_user, hashed_new_password):
                        st.success("✅ Account created successfully! Please go to the Login menu.")
                    else:
                        st.error("⚠️ Username already exists. Please choose another.")
else:
    username = st.session_state['username']

    # ==========================================
    # 👑 ADMIN "GOD MODE" (DATABASE VIEWER)
    # ==========================================
    if username.lower() == 'admin':
        st.title("⚙️ System Administrator Dashboard")
        st.error(" You have full access to the SQLite Database.")
        
        col_admin1, col_admin2 = st.columns([1, 2])
        
        with col_admin1:
            st.subheader("👥 Registered Users")
            all_users = get_all_users()
            st.dataframe(all_users, use_container_width=True)
            
            st.markdown("---")
            st.subheader("🛠️ Manage Users")
            user_list = all_users['username'].tolist()
            if 'admin' in user_list: user_list.remove('admin') 
            
            selected_user = st.selectbox("Select user to delete:", ["-- Select User --"] + user_list)
            if selected_user != "-- Select User --":
                if st.button(f"🚨 DELETE USER: {selected_user}"):
                    delete_user(selected_user)
                    st.success(f"User '{selected_user}' deleted.")
                    time.sleep(1) 
                    st.rerun() 
                    
            if st.button("Logout Admin"):
                st.session_state['logged_in'] = False
                st.session_state['username'] = ''
                st.rerun()
                
        with col_admin2:
            st.subheader("🌐 Global Scan History")
            all_history = get_all_history()
            if not all_history.empty:
                st.dataframe(all_history, use_container_width=True, hide_index=True)
            else:
                st.info("No scans have been performed on the system yet.")

    
   # ==========================================
    # 👤 NORMAL USER DASHBOARD
    # ==========================================
    else:
        st.title(f"🛡️ PhishGuard AI - Welcome, {username}!")
        st.markdown("---")

        # Sidebar Stats using Native Streamlit Metrics
        with st.sidebar:
            st.header("📊 Your Statistics")
            st.metric("AI Model Accuracy", f"{model_accuracy:.1f}%")
            
            history = get_user_history(username)
            if not history.empty:
                total_scans = len(history)
                phishing_count = len(history[history['verdict'] == 'PHISHING'])
                safe_count = total_scans - phishing_count
                
                col1, col2 = st.columns(2)
                col1.metric("Total Scans", total_scans)
                col2.metric("Threats Blocked", phishing_count)
                st.metric("Safe Links", safe_count)
            else:
                st.info("System Ready. Waiting for first scan.")
                
            st.markdown("---")
            if st.button("Logout"):
                st.session_state['logged_in'] = False
                st.session_state['username'] = ''
                st.rerun()

        # ==========================================
        # MAIN SCANNER AREA (Centered Layout)
        # ==========================================
        
        # Create 3 columns to center the scanner on wide screens
        left_spacer, center_col, right_spacer = st.columns([1, 2, 1])
        
        with center_col:
            # 1. Connect the input to Streamlit's memory
            if 'url_input' not in st.session_state:
                st.session_state.url_input = ""

            # 2. Function to clear the memory
            def clear_url():
                st.session_state.url_input = ""

            # 3. The text input 
            url_to_check = st.text_input(
                "Enter URL to scan:", 
                placeholder="https://example.com",
                key="url_input"
            )
            
            # 4. Put the buttons side-by-side inside the center column
            col_btn1, col_btn2 = st.columns([3, 1])
            
            with col_btn1:
                scan_clicked = st.button("🔍 Scan URL", type="primary", use_container_width=True)
                
            with col_btn2:
                st.button("🗑️ Clear", on_click=clear_url, use_container_width=True)
            
            # 5. Trigger the scan
            if scan_clicked:
                if url_to_check and clf is not None:
                    with st.spinner("Analyzing threat vectors..."):
                        time.sleep(1) 
                    
                    # ==========================================
                    # NEW FEATURE: CHECK IF SCANNED BEFORE
                    # ==========================================
                    past_scan = check_previous_scan(url_to_check)
                    if past_scan:
                        past_user, past_time, past_verdict = past_scan
                        st.info(f"🕒 **System Cache Note:** This exact URL was previously scanned by user '{past_user}' on {past_time}. Previous AI Verdict was: **{past_verdict}**.")
                    # ==========================================

                    # Extract Features
                    length = len(url_to_check)
                    has_at = 1 if '@' in url_to_check else 0
                    dots = url_to_check.count('.')
                    has_ip = 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url_to_check) else 0
                    
                    # Predict
                    prediction = clf.predict([[length, has_at, dots, has_ip]])
                    verdict = "PHISHING" if prediction[0] == 1 else "SAFE"
                    
                    # Save to Database (It still saves a new record for THIS user)
                    save_to_db(username, url_to_check, verdict)
                    
                    # Display Results
                    if verdict == "PHISHING":
                        st.error("🚨 **THREAT DETECTED:** This URL exhibits malicious characteristics consistent with phishing attacks.")
                    else:
                        st.success("✅ **SECURE CONNECTION:** No malicious indicators detected. This link appears to be legitimate.")
                    # Show Technical Analysis cleanly
                    st.subheader("🔬 Technical Analysis")
                    st.json({
                        "URL Length": f"{length} characters",
                        "Domain Dots": f"{dots} separators",
                        "@ Symbol Present": "Yes" if has_at else "No",
                        "Hidden IP Address": "Yes" if has_ip else "No"
                    })
                    
                elif clf is None:
                    st.error("Model failed to load. Check dataset.")
                else:
                    st.warning("Please enter a URL to analyze.")

        # ==========================================
        # FULL-WIDTH HISTORY SECTION
        # ==========================================
        # Notice this is un-indented! It sits outside the center_col 
        # so it uses the full width of the screen.
        
        st.markdown("---")
        st.subheader("📜 Your Recent Scan History")
        
        # Fetch fresh history after a scan to update the table instantly
        fresh_history = get_user_history(username) 
        if not fresh_history.empty:
            st.dataframe(fresh_history.head(10), use_container_width=True, hide_index=True)
        else:
            st.info("No scan history yet.")