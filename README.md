# Cumulonimbus API

The API of the Cumulonimbus ecosystem.

## The Cumulonimbus Ecosystem

- Cumulonimbus API (You are here.)
- [Cumulonimbus Thumbnailer](https://github.com/AlekEagle/cumulonimbus-thumbnailer)
- [Cumulonimbus Wrapper](https://github.com/AlekEagle/cumulonimbus-wrapper)
- [Cumulonimbus Documentation](https://github.com/AlekEagle/cumulonimbus-docs)
- [Cumulonimbus Frontend](https://github.com/AlekEagle/cumulonimbus-frontend)
- [Cumulonimbus Types](https://github.com/AlekEagle/cumulonimbus-types)

## What is in this repository?

This is the brain of Cumulonimbus, it's what the end-user talks to when using the frontend, a 3rd party application that uses Cumulonimbus, or a program the end-user configured to upload content to Cumulonimbus. Very little happens on Cumulonimbus without going through this first. Most end-users will not manually interact with this.

## Development

This section covers how to set up and run the Cumulonimbus API in a development environment.

### Prerequisites

- Node.js (v18 or later)
- PostgreSQL
- Redis
- A local SMTP server for email testing (e.g., MailHog, [Fake SMTP Server by Florian Gessner](https://github.com/gessnerfl/fake-smtp-server), etc.)

### Environment Variables

The Cumulonimbus API relies on several environment variables to configure its behavior. These variables are defined in the `.env` file, which should be created based on `development.env` for development and `production.env` for production. This will go over the necessary environment variables as defined in `example.env` in more detail.

- `DATABASE_*`: Configuration for the PostgreSQL DB connection, including the host, port, username, password, and database itself.
- `REDIS_*`: Configuration for the Redis connection, including the host, port, and password.
- `SMTP_*`: Configuration for the SMTP server, including the host, port, username, and password.
- `INSTANCE`: The instance ID of the API, typically set in the systemd service file and not in the `.env` file unless you're just running one for development/small setups you know won't grow to needing load balancing.
- `PORT`: The port the API should listen on. While it is detailed in the `example.env` file, if you really need to override it, you should do so in your systemd service file or daemon configuration.
- `HOST`: The host address the server will bind to. If unspecified, it will default to `127.0.0.1`.
- `BASE_UPLOAD_PATH`: The base path where uploaded content will be stored.
- `BASE_THUMBNAIL_PATH`: The base path where generated thumbnails will be stored. We need to know where to find them so when an original upload is deleted, the corresponding thumbnails can also be removed.
- `DEFAULT_DOMAIN`: The default CDN domain used for serving content.
- `WEBAUTHN_RPID`: The Relying Party ID for WebAuthn, set this to the domain your frontend is served from. (e.g., `localhost` for development)
- `TOKEN_ISSUERS`: A comma-separated list of allowed token issuers, the first one will be used to issue tokens. (Necessary if you are migrating from one token issuing domain to another.)
- `FRONTEND_BASE_URL`: The base URL of the frontend application.
- `THUMBNAIL_BASE_URL`: The base URL for accessing generated thumbnails.

### Setup

1. Clone the repository:

   ```bash
   git clone https://github.com/AlekEagle/cumulonimbus-api.git
   cd cumulonimbus-api
   ```

2. Install dependencies:

   ```bash
   npm install
   ```

3. Create a `.env` file based on `development.env`:

   ```bash
   cp development.env .env
   ```

4. Adjust the environment variables in `.env` as needed.

5. Generate JWT certificates:

   ```bash
   # Directly using ./gencerts.sh
   ./gencerts.sh

   # via npm script
   npm run generate-certificates
   ```

### Running the Development Server

Start the development server with:

```bash
npm run dev
```

The server should now be running and accessible at the address specified in your `.env` file (e.g., `http://localhost:5173`).

## Deployment

Deployment of the Cumulonimbus API typically involves setting up a production environment with the necessary services (PostgreSQL, Redis, SMTP server, etc.) and configuring the environment variables in a `.env` file based on `production.env`.

After configuring your environment, you can deploy the Cumulonimbus API using the included SystemD service file.

1. Copy the provided service file to the SystemD directory:

   ```bash
   sudo cp cumulonimbus-api@.service /etc/systemd/system/
   ```

2. Update all environment variables in between the `TO BE FILLED BY OEM` markers in the service file to match your production environment. (User/group to run as, working directory, )

3. Reload the SystemD daemon to recognize the new service:

   ```bash
   sudo systemctl daemon-reload
   ```

4. Enable and start the service, it's argument being the instance ID:

   ```bash
   sudo systemctl enable cumulonimbus-api@0.service
   sudo systemctl start cumulonimbus-api@0.service
   ```

5. Check the status of the service:

   ```bash
   sudo systemctl status cumulonimbus-api@0.service
   ```
