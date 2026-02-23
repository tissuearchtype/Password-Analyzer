import hashlib
import math
import re

def calculate_entropy(password):
    charset = 0
    if re.search(r"[a-z]", password):
        charset += 26
    if re.search(r"[A-Z]", password):
        charset += 26
    if re.search(r"[0-9]", password):
        charset += 10
    if re.search(r"[!@#$%^&*()_+=-]", password):
        charset += 14

    if charset == 0:
        return 0

    entropy = len(password) * math.log2(charset)
    return round(entropy, 2)

def analyze_password(password):
    score = 0
    feedback = []

    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Password should be at least 8 characters long.")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add uppercase letters.")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add lowercase letters.")

    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("Add numbers.")

    if re.search(r"[!@#$%^&*()_+=-]", password):
        score += 1
    else:
        feedback.append("Add special characters.")

    return score, feedback

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


print("SecurePass - Password Security Analyzer\n")
password = input("Enter a password to analyze: ")

entropy = calculate_entropy(password)
score, feedback = analyze_password(password)
hashed = hash_password(password)

print("\n Analysis Report ")
print(f"Strength Score: {score}/5")
print(f"Estimated Entropy: {entropy} bits")
print(f"SHA-256 Hash: {hashed}")

if feedback:
    print("\nRecommendations:")
    for item in feedback:
        print("-", item)
else:
    print("\nPassword looks strong!")

print("\n------------------------")