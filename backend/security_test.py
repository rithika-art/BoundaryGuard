import sqlite3

# Test 1: Hardcoded Credential
password = "admin123"
api_key = "my_secret_key"

# Test 2: Dangerous Code Execution
user_input = input("Enter something: ")
result = eval(user_input)

# Test 3: Possible SQL Injection
connection = sqlite3.connect(":memory:")
cursor = connection.cursor()

name = input("Enter your name: ")

query = "SELECT * FROM users WHERE name = '" + name + "'"
cursor.execute(query)

connection.close()