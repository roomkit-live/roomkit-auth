This RSA key is a generated, public test fixture. It authenticates only the loopback fake issuer in unit tests. Never use it for a real service.

`test-only-certificate.pem` is a self-signed certificate of that key (subject and issuer `CN=test-only-app`, valid from 2026-01-01 for ten years), made for the Microsoft Entra tests. Its SHA-1 thumbprint is `E6CA9F37B937E150726AF0870D9E8C315E9ADC0F`. It identifies no application.
