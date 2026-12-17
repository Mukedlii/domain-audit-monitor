# Apify Python Actor — based on the official apify/actor-python template.
FROM apify/actor-python:3.13

# Install dependencies.
COPY requirements.txt ./requirements.txt
RUN echo "PIP version: $(pip --version)" \
    && pip install --no-cache-dir -r requirements.txt

# Copy the Actor source code.
COPY . ./

# Run the Actor.
CMD ["python", "-m", "src"]
