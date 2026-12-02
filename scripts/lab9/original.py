def check(value):
    return value == "2026_КБЗІ-23-1_Бас_Артьом_варіант:1_"


value = input("Enter control value: ")

if check(value):
    print("Access granted")
else:
    print("Access denied")