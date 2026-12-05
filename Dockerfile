FROM python:3

WORKDIR /app

COPY common.txt .
COPY credits.txt .
COPY password.py .
COPY wordfreq-en-25000-log.json .
COPY words_dictionary.json .

CMD ["python3", "password.py"]