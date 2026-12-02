def f(x):
    a = ["2026", "КБЗІ-23-1", "Бас", "Артьом"]
    b = "".join(map(chr, [58, 49, 95]))
    c = "_".join(a) + "_варіант" + b
    return x == c


v = input("Enter control value: ")
print(["Access denied", "Access granted"][int(f(v))])