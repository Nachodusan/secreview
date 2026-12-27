import subprocess


async def on_message(update, context):
    text = update.message.text
    user = update.effective_user.username
    if text.startswith("/uptime"):
        result = subprocess.check_output(["uptime"])
        await update.message.reply_text(f"{user}: {result.decode()}")
