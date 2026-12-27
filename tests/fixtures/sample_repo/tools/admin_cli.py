import os
import sys

from app.db import UserRepo, connect


def main():
    user_id = sys.argv[1]
    token = os.environ.get("ADMIN_TOKEN")
    extra = input("reason: ")
    repo = UserRepo(connect())
    print(repo.by_id(user_id), token, extra)


if __name__ == "__main__":
    main()
