"""Which NVD products a recognised technology stands for (ADR 021).

The names are those of the fingerprints in httpx, as assets store them. Each NVD name
was checked against the NVD API: it exists and has CVEs. A technology that is missing
here is reported as not checked, so a wrong guess is worse than a gap.
"""

from __future__ import annotations

from typing import Final

PRODUCTS: Final[dict[str, tuple[str, ...]]] = {
    "adminer": ("adminer:adminer",),
    "adobe coldfusion": ("adobe:coldfusion",),
    "angularjs": (
        "angularjs:angular.js",
        "angularjs:angularjs",
    ),
    "apache http server": ("apache:http_server",),
    "apache tomcat": ("apache:tomcat",),
    "apache traffic server": ("apache:traffic_server",),
    "atlassian confluence": (
        "atlassian:confluence",
        "atlassian:confluence_server",
        "atlassian:confluence_data_center",
    ),
    "atlassian jira": (
        "atlassian:jira",
        "atlassian:jira_server",
        "atlassian:jira_data_center",
    ),
    "axios": ("axios:axios",),
    "bootstrap": ("getbootstrap:bootstrap",),
    "caddy": ("caddyserver:caddy",),
    "cakephp": ("cakephp:cakephp",),
    "ckeditor": ("ckeditor:ckeditor",),
    "codeigniter": ("codeigniter:codeigniter",),
    "craft cms": ("craftcms:craft_cms",),
    "datatables": ("datatables:datatables.net",),
    "discourse": ("discourse:discourse",),
    "django": ("djangoproject:django",),
    "drupal": ("drupal:drupal",),
    "envoy": ("envoyproxy:envoy",),
    "express": ("openjsf:express",),
    "flask": ("palletsprojects:flask",),
    "ghost": ("ghost:ghost",),
    "gitea": ("gitea:gitea",),
    "gitlab": ("gitlab:gitlab",),
    "grafana": ("grafana:grafana",),
    "gunicorn": ("gunicorn:gunicorn",),
    "handlebars": ("handlebarsjs:handlebars",),
    "iis": (
        "microsoft:internet_information_server",
        "microsoft:internet_information_services",
    ),
    "jenkins": ("jenkins:jenkins",),
    "jetty": (
        "eclipse:jetty",
        "mortbay:jetty",
    ),
    "joomla": ("joomla:joomla\\!",),
    "jquery": ("jquery:jquery",),
    "jquery ui": ("jqueryui:jquery_ui",),
    "keycloak": ("redhat:keycloak",),
    "kibana": (
        "elastic:kibana",
        "elasticsearch:kibana",
    ),
    "laravel": (
        "laravel:laravel",
        "laravel:framework",
    ),
    "liferay": ("liferay:liferay_portal",),
    "lighttpd": ("lighttpd:lighttpd",),
    "litespeed": ("litespeedtech:litespeed_web_server",),
    "lodash": ("lodash:lodash",),
    "magento": (
        "magento:magento",
        "adobe:commerce",
    ),
    "mariadb": ("mariadb:mariadb",),
    "mediawiki": ("mediawiki:mediawiki",),
    "moment.js": ("momentjs:moment",),
    "moodle": ("moodle:moodle",),
    "mysql": (
        "oracle:mysql",
        "mysql:mysql",
        "oracle:mysql_server",
    ),
    "next.js": (
        "vercel:next.js",
        "zeit:next.js",
    ),
    "nextcloud": ("nextcloud:nextcloud_server",),
    "nginx": (
        "f5:nginx",
        "nginx:nginx",
    ),
    "node.js": ("nodejs:node.js",),
    "nuxt.js": ("nuxt:nuxt",),
    "opencart": ("opencart:opencart",),
    "openresty": ("openresty:openresty",),
    "openssl": ("openssl:openssl",),
    "owncloud": ("owncloud:owncloud",),
    "perl": ("perl:perl",),
    "php": ("php:php",),
    "phpbb": ("phpbb:phpbb",),
    "phpmyadmin": ("phpmyadmin:phpmyadmin",),
    "postgresql": ("postgresql:postgresql",),
    "prestashop": ("prestashop:prestashop",),
    "python": ("python:python",),
    "react": ("facebook:react",),
    "redmine": ("redmine:redmine",),
    "roundcube": ("roundcube:webmail",),
    "ruby": ("ruby-lang:ruby",),
    "ruby on rails": (
        "rubyonrails:rails",
        "rubyonrails:ruby_on_rails",
    ),
    "sonarqubes": ("sonarsource:sonarqube",),
    "strapi": ("strapi:strapi",),
    "symfony": ("sensiolabs:symfony",),
    "tinymce": (
        "tiny:tinymce",
        "tinymce:tinymce",
    ),
    "typo3 cms": ("typo3:typo3",),
    "umbraco": ("umbraco:umbraco_cms",),
    "underscore.js": ("underscorejs:underscore",),
    "varnish": (
        "varnish-software:varnish_cache",
        "varnish_cache_project:varnish_cache",
    ),
    "wordpress": ("wordpress:wordpress",),
    "zabbix": ("zabbix:zabbix",),
    "zimbra": (
        "zimbra:collaboration",
        "synacor:zimbra_collaboration_suite",
        "zimbra:zimbra_collaboration_suite",
    ),
}
