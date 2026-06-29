import pandas as pd
import random

def generate_url(is_phishing):
    if is_phishing:
        # Phishing URLs: Long, many dots, IP addresses, @ symbols
        domains = ["192.168.1.144", "secure-update.account.verify.com", "login.paypal.com.auth-verify.tk", "10.0.0.5"]
        paths = ["/login.php?session=8475", "/update@bank.com", "/admin/security-check"]
        url = "http://" + random.choice(domains) + random.choice(paths)
        # Randomly make it very long to simulate URL hiding
        if random.random() > 0.5:
            url += "&token=" + "aX9" * random.randint(10, 25)
    else:
        # Safe URLs: Short, standard domains, no IPs
        domains = ["google.com", "wikipedia.org", "github.com", "amazon.com", "apple.com", "netflix.com"]
        paths = ["/", "/about", "/contact", "/products", "/home"]
        url = "https://www." + random.choice(domains) + random.choice(paths)
        
    return url

print("⏳ Generating massive dataset...")
data = []

# Generate 1,000 links
for _ in range(1000):
    label = random.choice([0, 1]) # 0 for Safe, 1 for Phishing
    data.append({"url": generate_url(label), "label": label})

# Save to your existing CSV file, replacing the old 10 links
df = pd.DataFrame(data)
df.to_csv("my_links.csv", index=False)

print(f"✅ Success! my_links.csv now contains {len(df)} links.")