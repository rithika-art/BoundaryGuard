import sqlite3
username = input("Enter username: ")
cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")