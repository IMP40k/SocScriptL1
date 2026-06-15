Это Python-инструмент для анализа киберугроз, который объединяет несколько Threat Intelligence источников и систем проверки в единый SOC-пайплайн.

Скрипт принимает на вход:
URL
Domain
IP address
File hash (MD5 / SHA1 / SHA256)

и выполняет комплексную проверку через:
VirusTotal API
Kaspersky Threat Intelligence API
ANY.RUN sandbox
SSL/TLS certificate inspection
WHOIS / domain metadata analysis

Возможности:
Анализ угроз
Проверка репутации URL, IP и доменов через VirusTotal
Детект вредоносной активности по движкам AV
Категоризация сайтов (phishing, malware, clean)

SSL/TLS анализ
Извлечение SSL сертификата сайта
Определение:
Issuer (центр сертификации)
Subject (домен)
срок действия сертификата
Проверка доверенности CA (например: DigiCert, Google Trust Services, Let’s Encrypt)

Network Intelligence
Анализ IP через Threat Intelligence источники
WHOIS информация (регистрация домена, сроки, владелец)
HTTP заголовки и security headers

Sandbox Analysis
Интеграция с ANY.RUN для динамического анализа URL (не проверено, бесплатный api не дает возможности для проверки)

