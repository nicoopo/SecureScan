# ── Stage 1 : dépendances Composer ──────────────────────────────────────────
FROM composer:2 AS vendor

WORKDIR /app
COPY composer.json composer.lock symfony.lock* ./
RUN composer install \
    --no-dev \
    --no-scripts \
    --no-autoloader \
    --ignore-platform-reqs \
    --prefer-dist

COPY . .
RUN composer dump-autoload --optimize --no-dev

# ── Stage 2 : image runtime ───────────────────────────────────────────────────
FROM php:8.4-fpm-alpine AS app

LABEL maintainer="CyberSafe Solutions <dev@cybersafe.fr>"

# Dépendances système + extensions PHP
RUN apk add --no-cache \
        bash \
        git \
        unzip \
        curl \
        libzip-dev \
        icu-dev \
        oniguruma-dev \
        libxml2-dev \
        mysql-client \
        nodejs \
        npm \
        python3 \
        py3-pip \
    && apk add --no-cache --virtual .build-deps \
        autoconf \
        g++ \
        make \
    && docker-php-ext-install \
        pdo \
        pdo_mysql \
        mysqli \
        zip \
        intl \
        opcache \
        mbstring \
        xml \
    && pecl install apcu \
    && docker-php-ext-enable apcu \
    && apk del .build-deps


# Copier Composer depuis l'image officielle
COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
# ── Semgrep (SAST) ────────────────────────────────────────────────────────────
RUN pip3 install semgrep --break-system-packages

# Config PHP
COPY docker/php/php.ini     /usr/local/etc/php/conf.d/securescan.ini

WORKDIR /var/www/html

COPY --from=vendor /app/vendor ./vendor
COPY . .

# AssetMapper
RUN php bin/console importmap:install --no-interaction || true

# Permissions
RUN mkdir -p var/cache var/log var/uploads var/projects \
    && chown -R www-data:www-data var \
    && chmod -R 775 var

EXPOSE 9000
CMD ["php-fpm"]

# ── Stage 3 : PHP de prod (code figé, CSS et assets compilés, opcache actif) ──
FROM app AS prod
ENV APP_ENV=prod APP_DEBUG=0
RUN printf 'opcache.enable=1\nopcache.validate_timestamps=0\nopcache.memory_consumption=128\nopcache.max_accelerated_files=20000\n' > /usr/local/etc/php/conf.d/zz-prod.ini \
    && php bin/console importmap:install \
    && php bin/console assets:install public \
    && php bin/console tailwind:build --minify \
    && php bin/console asset-map:compile \
    && php bin/console cache:warmup \
    && chown -R www-data:www-data var

# ── Stage 4 : Nginx de prod (sert public/, passe le PHP au conteneur app) ─────
FROM nginx:1.27-alpine AS web
COPY docker/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY --from=prod /var/www/html/public /var/www/html/public
