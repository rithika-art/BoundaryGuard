import hashlib
import pickle

password = "admin123"

user_input = input("Enter username: ")
result = eval(user_input)

hashed = hashlib.md5(password.encode()).hexdigest()

data = pickle.dumps({"name": "Rithika"})
loaded_data = pickle.loads(data)

print(hashed)
print(loaded_data)