import logging
from datetime import datetime

# Configure logging
logging.basicConfig(
    filename="events.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def log_event(event: str, level: str = "info"):
    """
    Logs an event to the events.log file and prints it.
    :param event: The message to log.
    :param level: Logging level ('info', 'warning', 'error').
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    message = f"[{timestamp}] {event}"

    if level == "info":
        logging.info(message)
    elif level == "warning":
        logging.warning(message)
    elif level == "error":
        logging.error(message)

    print(message)
