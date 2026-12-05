#Intro to Cyber Group Project
#Password Strength Checker
#Authors: Nathan Rouse, John Gawlinski

import sys
import json


# Common character substitutions
SUBSTITUTIONS = {
    "@": "a",
    "4": "a",
    "3": "e",
    "1": "i",
    "!": "i",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "8": "b"
}


# Normalize common password mutations
def normalize_password(password):
    normalized = ""

    for char in password.lower():
        normalized += SUBSTITUTIONS.get(char, char)

    return normalized


# Calculate the Levenshtein edit distance between two strings
def edit_distance(first, second):
    rows = len(first) + 1
    cols = len(second) + 1

    dp = [[0] * cols for _ in range(rows)]

    for i in range(rows):
        dp[i][0] = i

    for j in range(cols):
        dp[0][j] = j

    for i in range(1, rows):
        for j in range(1, cols):
            if first[i - 1] == second[j - 1]:
                cost = 0
            else:
                cost = 1

            dp[i][j] = min(
                dp[i - 1][j] + 1,        # Deletion
                dp[i][j - 1] + 1,        # Insertion
                dp[i - 1][j - 1] + cost  # Replacement
            )

    return dp[-1][-1]


# Quickly check whether two strings are one edit apart
def is_one_edit_apart(first, second):
    if abs(len(first) - len(second)) > 1:
        return False

    if len(first) == len(second):
        differences = sum(
            a != b for a, b in zip(first, second)
        )
        return differences == 1

    if len(first) > len(second):
        first, second = second, first

    i = 0
    j = 0
    differences = 0

    while i < len(first) and j < len(second):
        if first[i] == second[j]:
            i += 1
            j += 1
        else:
            differences += 1
            j += 1

            if differences > 1:
                return False

    return True


# Detect passwords with small spelling mutations
def find_similar_password(password, candidates):
    if len(password) < 5:
        return None

    for candidate in candidates:
        if len(candidate) < 5:
            continue

        if abs(len(password) - len(candidate)) > 1:
            continue

        if is_one_edit_apart(password, candidate):
            if edit_distance(password, candidate) == 1:
                return candidate

    return None


# Detect common passwords with added prefixes or suffixes
def detect_affixes(password, candidates):
    for candidate in candidates:
        if len(candidate) < 5:
            continue

        if candidate in password:
            index = password.find(candidate)

            prefix = password[:index]
            suffix = password[index + len(candidate):]

            if prefix or suffix:
                return candidate, prefix, suffix

    return None, "", ""


# Estimate the number of guesses for a mutated password
def mutation_guess_estimate(base_rank, substitutions=0,
                            edits=0, extra_chars=0):

    attempts = base_rank

    attempts *= 20 ** substitutions
    attempts *= 100 ** edits
    attempts *= 10 ** extra_chars

    return attempts


# Display the estimated cracking time
def display_mutation_estimate(password, attempts):

    if password.isdigit():
        charset = 10
    elif password.isalpha():
        charset = 52
    elif password.isalnum():
        charset = 62
    else:
        charset = 96

    brute_force_attempts = charset ** len(password)

    attempts = min(attempts, brute_force_attempts)

    time, unit = calculate(len(password), attempts)

    print("Estimated guesses:", f"{attempts:,}")
    print("Estimated cracking time:", f"{time:.6g}", unit)


#Establishing the base calculating function for mostly random sets
def calculate(tokenlength,attempts):
    unit = "seconds"


    seconds = attempts / rate
    minutes = seconds / 60
    hours = minutes / 60
    days = hours / 24
    weeks = days / 7
    years = days / 365

    if years >= 1:
        time = years
        unit = "years"
    elif weeks >= 1:
        time = weeks
        unit = "weeks"
    elif days >= 1:
        time = days
        unit = "days"
    elif hours >= 1:
        time = hours
        unit = "hours"
    elif minutes >= 1:
        time = minutes
        unit = "minutes"
    else:
        time = seconds
        unit = "seconds"
    return time, unit

print("=== Password Strength Estimator ===")
print("Estimates are based on simplified password attack models.")
print("Actual cracking times may vary.")
print("Use example passwords rather than real personal passwords.")
print()
#Take initial input
print("Enter the password you wish to test.")
password = input()

while not password:
    print("Password cannot be empty. Please try again.")
    password = input()
normalized_password = normalize_password(password)
print("Enter how many attempts you are expecting your password to be brute forced per second.")
print("Rate limited interfaces can expect single digits, offline attacks can expect ~200 billion on the highest end gpus such as a 5090.")
print("You can use 1 billion (1000000000) (10 digits, 9 zeroes) as a default.")
while True:
    try:
        rate = int(input())

        if rate <= 0:
            print("Please enter a number greater than zero.")
            continue

        break

    except ValueError:
        print("Invalid input. Please enter a positive whole number.")
#Parse through the list of 100k most common passwords
with open("common.txt", "r", encoding="utf-8") as file:
    lines = [line.rstrip("\n") for line in file]
# Assign a rank to each common password
common_rank = {}

for i, entry in enumerate(lines):
    common_rank.setdefault(entry, i + 1)

with open("words_dictionary.json", "r") as file:
    words = json.load(file)
#But a dictionary alone doesn't tell the full story, a word like "the" doesn't have the same 1/370k chance as others
#For this, we have a second dictionary, much smaller, 25k instead of 400k, but providing frequency data
with open("wordfreq-en-25000-log.json", "r") as file:
    wordsfreq = json.load(file)
    
wordrank = {}
for i, entry in enumerate(wordsfreq):
    wordrank[entry[0]] = i + 1

# Prioritize longer dictionary words
wordsfreq_sorted = sorted(
    wordsfreq,
    key=lambda entry: len(entry[0]),
    reverse=True
)

words_sorted = sorted(
    words,
    key=len,
    reverse=True
)

#Before calculating, it's best to see if the given password matches a common one.
#Brute force attacks will likely go straight for these before random probability and time becomes a factor.
# Count character substitutions and capitalization changes
substitutions = sum(
    original != normalized
    for original, normalized in zip(password, normalized_password)
)

# Exact common password detection
if password in common_rank:
    print("Your password was found in the common password list.")

    attempts = common_rank[password]

    display_mutation_estimate(password, attempts)
    sys.exit()

# Normalized common password detection
if not password.isdigit() and normalized_password in common_rank:
    print("Your password is a mutation of a common password.")
    print("Base password:", normalized_password)

    attempts = mutation_guess_estimate(
        common_rank[normalized_password],
        substitutions=substitutions
    )

    display_mutation_estimate(password, attempts)
    sys.exit()

# Prefix and suffix detection
base_password, prefix, suffix = detect_affixes(
    normalized_password, lines
)

if base_password is not None and not password.isdigit():

    start = len(prefix)
    end = start + len(base_password)

    original_prefix = password[:start]
    original_suffix = password[end:]

    base_substitutions = sum(
        original != normalized
        for original, normalized in zip(
            password[start:end], base_password
        )
    )

    print("Your password contains a common password.")
    print("Base password:", base_password)

    if original_prefix:
        print("Detected prefix:", original_prefix)

    if original_suffix:
        print("Detected suffix:", original_suffix)

    attempts = mutation_guess_estimate(
        common_rank[base_password],
        substitutions=base_substitutions,
        extra_chars=len(prefix) + len(suffix)
    )

    display_mutation_estimate(password, attempts)
    sys.exit()

# Edit distance detection
similar_password = None

if not password.isdigit():
    similar_password = find_similar_password(
        normalized_password, lines
    )

if similar_password is not None:
    print("Your password is similar to a common password.")
    print("Possible base password:", similar_password)
    print("Edit distance: 1")

    attempts = mutation_guess_estimate(
        common_rank[similar_password],
        substitutions=substitutions,
        edits=1
    )

    display_mutation_estimate(password, attempts)
    sys.exit()
    
#Open the dictionary file to look for immediate dictionary words
with open("words_dictionary.json", "r") as file:
    words = json.load(file)
#But a dictionary alone doesn't tell the full story, a word like "the" doesn't have the same 1/370k chance as others
#For this, we have a second dictionary, much smaller, 25k instead of 400k, but providing frequency data
with open("wordfreq-en-25000-log.json", "r") as file:
    wordsfreq = json.load(file)
    
wordrank = {}
for i, entry in enumerate(wordsfreq):
    wordrank[entry[0]] = i + 1

# Prioritize longer dictionary words
wordsfreq_sorted = sorted(
    wordsfreq,
    key=lambda entry: len(entry[0]),
    reverse=True
)
#From here, we should gather a bit of information on the password. Passwords using just letters are going to be much easier cracked.
#Passwords using letters and numbers are going to be better, but not there.
#When symbols enter, things become much less predictable and closer to raw random permutations of the character list.
justletters = password.isalpha()
justnumbers = password.isdigit()
hassymbols = not password.isalnum()
wordcount = 0
wordlist = []
newpassword = normalized_password
#The following variable is the compression of words into their frequency
#such that something like "the" represents being a top ten token in a dictionary attack,
#rather than something like 96^3 from its raw characters.
#Wasn't sure how to give it a descriptive yet still reasonably short name.
dictionaries = 0
wordfound = False
# Search both dictionaries for known words
if not justnumbers:

    # Search the frequency-ranked dictionary
    for word in wordsfreq_sorted:
        if len(word[0]) >= 4 and word[0] in newpassword:
            wordcount += 1
            wordlist.append(word[0])
            wordfound = True
            newpassword = newpassword.replace(word[0], "", 1)
            dictionaries += wordrank[word[0]]

    # Search the larger dictionary
    for word in words_sorted:
        if len(word) >= 4 and word in newpassword:
            wordcount += 1
            wordlist.append(word)
            wordfound = True
            newpassword = newpassword.replace(word, "", 1)
            dictionaries += 210000


# Check for spelling mutations in dictionary words
similar_word = None
spelling_attempts = None

if not justnumbers:

    # Search the frequency-ranked dictionary
    similar_word = find_similar_password(
        normalized_password, wordrank
    )

    if similar_word is not None:
        base_rank = wordrank[similar_word]

    else:
        # Search the larger dictionary
        similar_word = find_similar_password(
            normalized_password, words_sorted
        )

        base_rank = 210000

    if similar_word is not None:
        print("Your password resembles a dictionary word.")
        print("Possible base word:", similar_word)
        print("Edit distance: 1")

        spelling_attempts = mutation_guess_estimate(
            base_rank,
            substitutions=substitutions,
            edits=1
        )


# Determine the character set size
if justnumbers:
    charset = 10
elif justletters:
    charset = 52
elif hassymbols:
    charset = 96
else:
    charset = 62

# Calculate the standard brute-force estimate
brute_force_attempts = charset ** len(password)

# Calculate the dictionary-based estimate
if wordfound:
    dictionary_attempts = max(1, dictionaries)

    dictionary_attempts *= charset ** len(newpassword)
    dictionary_attempts *= 20 ** substitutions

    attempts = min(brute_force_attempts, dictionary_attempts)

    print("Dictionary words detected:", ", ".join(wordlist))
    print("Remaining characters:", len(newpassword))
    print("Dictionary-based guesses:", f"{dictionary_attempts:,}")
else:
    attempts = brute_force_attempts

# Compare spelling mutation estimate with existing estimates
if spelling_attempts is not None:
    print("Spelling mutation guesses:", f"{spelling_attempts:,}")

    attempts = min(attempts, spelling_attempts)


# Calculate the final cracking time
time, unit = calculate(len(password), attempts)

print("Character set size:", charset)
print("Standard brute-force guesses:", f"{brute_force_attempts:,}")
print("Estimated guesses:", f"{attempts:,}")
print("Estimated cracking time:", f"{time:.6g}", unit)
