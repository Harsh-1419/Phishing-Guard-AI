import pandas as pd
from sklearn.model_selection import train_test_split
import re

# 1. Load the data
df = pd.read_csv('my_links.csv')

# 2. Feature: URL Length
df['url_length'] = df['url'].apply(len)

# 3. Feature: Presence of '@'
# This returns True if '@' is in the URL, and False if it isn't
df['has_at_symbol'] = df['url'].apply(lambda x: 1 if '@' in x else 0)

# 4. Separate the Features (X) from the Target (y)
# X is usually capital because it's a table (multiple columns)
df['dot_count'] = df['url'].apply(lambda x: x.count('.'))

# Feature: Does the URL contain an IP address?
df['has_ip'] = df['url'].apply(lambda x: 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', x) else 0)

# 1. Define the 'Questions' (Features) and 'Answers' (Target)
X = df[['url_length', 'has_at_symbol', 'dot_count', 'has_ip']]
y = df['label']

# 2. Split the data (80% for training, 20% for testing)
# We use 'random_state=42' just to make sure the split is the same every time you run it
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.20, random_state=42)

print("Step 1: X and y defined.")
print(f"Step 2: Data split! Training rows: {len(X_train)}, Testing rows: {len(X_test)}")

print("\n--- Features (X) ---")
print(X)
print("\n--- Target Answer (y) ---")
print(y)

from sklearn.tree import DecisionTreeClassifier

# 1. Initialize the 'Brain' (The Model)
# We call it 'model'
model = DecisionTreeClassifier()

# 2. THE TRAINING STEP (This is the magic!)
# We use the 'fit' command to teach the model
# Train the brain using the 'Study Set' only
model.fit(X_train, y_train)

print("\n--- Training Complete! ---")
print("The AI has learned from your 4 links.")
# 5. TEST DATA: A new, long link with an '@' symbol
# Let's say: Length is 80, and it HAS an @ symbol (1)
new_link_features = [[55, 3, 4, 0]]

# 6. ASK THE BRAIN FOR A VERDICT
prediction = model.predict(new_link_features)

print("\n--- NEW URL TEST ---")
if prediction[0] == 1:
    print("AI VERDICT: PHISHING (Dangerous!)")
else:
    print("AI VERDICT: SAFE")

from sklearn.metrics import accuracy_score

# 1. Ask the AI to take the 'Final Exam'
# We give it the 2 hidden links (X_test) and ask for its guesses
test_predictions = model.predict(X_test)

# 2. Compare the AI's guesses to the REAL answers (y_test)
score = accuracy_score(y_test, test_predictions)

print(f"\n--- MODEL PERFORMANCE ---")
print(f"Accuracy Score: {score * 100}%")