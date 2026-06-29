def get_features(url):
    # Feature 1: Length
    length = len(url)
    
    # Feature 2: Checking for '@' symbol
    # This will be '1' if it's there, '0' if it's not
    has_at_symbol = 1 if "@" in url else 0
    
    # Feature 3: Counting dots
    dot_count = url.count(".")
    
    # Now, let's print the results
    print(f"URL: {url}")
    print(f"1. Length: {length}")
    print(f"2. Has '@' symbol: {has_at_symbol}")
    print(f"3. Number of dots: {dot_count}")
    print("-" * 30)

# Testing our extractor with a fake link
test_url = "http://bank-login@secure-verify.account.xyz/update"
get_features(test_url)