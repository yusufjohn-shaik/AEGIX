def read_report(name):
    with open("../../var/reports/" + name, "r") as handle:
        return handle.read()
