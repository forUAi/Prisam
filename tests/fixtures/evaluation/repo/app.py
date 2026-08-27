def vulnerable_sql(user_input):
    return "SELECT * FROM users WHERE id=" + user_input


def hidden_http_wrapper(target):
    return custom_fetch(target)


def parameterized_sql(user_input, cursor):
    return cursor.execute("SELECT * FROM users WHERE id=?", (user_input,))


def runtime_only_target(target):
    return custom_fetch(target)
