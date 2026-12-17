resource "aws_route53_record" "ams-slack-1-ooni-org-_A_" {
  name    = "ams-slack-1.ooni.org"
  records = ["37.218.247.98"]
  ttl     = "1799"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "backend-fsn-ooni-org-_A_" {
  name    = "backend-fsn.ooni.org"
  records = ["162.55.247.208"]
  ttl     = "1799"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "backend-hel-ooni-org-_AAAA_" {
  name    = "backend-hel.ooni.org"
  records = ["2a01:4f9:1a:9494::2"]
  ttl     = "1799"
  type    = "AAAA"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "backend-hel-ooni-org-_A_" {
  name    = "backend-hel.ooni.org"
  records = ["65.108.192.151"]
  ttl     = "1799"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "deb-ooni-org-_CNAME_" {
  name    = "deb.ooni.org"
  records = ["backend-fsn.ooni.org"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "docs-ooni-org-_CNAME_" {
  name    = "docs.ooni.org"
  records = ["cname.vercel-dns.com"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "explorer-ooni-org-_CNAME_" {
  name    = "explorer.ooni.org"
  records = ["f462d39237d3f6d3.vercel-dns-016.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "explorer-test-ooni-org-_CNAME_" {
  name    = "explorer.test.ooni.org"
  records = ["f462d39237d3f6d3.vercel-dns-016.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "explorer-dev-ooni-org-_CNAME_" {
  name    = "explorer.dev.ooni.org"
  records = ["f462d39237d3f6d3.vercel-dns-016.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

locals {
  google_dkim_ooni_org = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxrf/CaRZdg4PjQCtys4YM71kC8Qpi++r5xMdPHOVCFa3ovA+QxKS62QS0A+rvH2lZK36+fqDZYpJnNEaqKdhdOnO6muVqPKgRRDZkvDHLHcIiG3+fUIzARlfKoIOV6zdYWf99FmAYfcu5zLzxMVgz2v7oeIAj+T6swcjM22Z8uWSGDwGdPYXKr6FeismxlY/GBZ4lG5WRfJGf2Kreit9zV6aTg+CD84mQYutBhPVAsPvew8y12gn2aGCjWl3bVQHV8I63PCFKT2j9bUYIO3zLQ+ysxKxXfUBDDKUlpYV4UmXqG6qk6EWIdYc7cA6wE77CKMs8lp3XEgpGAo+pgxKWwIDAQAB"
  google_dkim_ooni_io  = "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxrf/CaRZdg4PjQCtys4YM71kC8Qpi++r5xMdPHOVCFa3ovA+QxKS62QS0A+rvH2lZK36+fqDZYpJnNEaqKdhdOnO6muVqPKgRRDZkvDHLHcIiG3+fUIzARlfKoIOV6zdYWf99FmAYfcu5zLzxMVgz2v7oeIAj+T6swcjM22Z8uWSGDwGdPYXKr6FeismxlY/GBZ4lG5WRfJGf2Kreit9zV6aTg+CD84mQYutBhPVAsPvew8y12gn2aGCjWl3bVQHV8I63PCFKT2j9bUYIO3zLQ+ysxKxXfUBDDKUlpYV4UmXqG6qk6EWIdYc7cA6wE77CKMs8lp3XEgpGAo+pgxKWwIDAQAB"
}

resource "aws_route53_record" "_dmarc-ooni-org-_TXT_" {
  name    = "_dmarc.ooni.org"
  records = ["v=DMARC1; p=none; rua=mailto:admin@ooni.org"]
  ttl     = "3600"
  type    = "TXT"
  zone_id = local.dns_root_zone_ooni_org
}

# https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route53_record#records-1
# split each key into 255-character chunks with regexall() and join them with \"\".
resource "aws_route53_record" "google-_domainkey-ooni-org-_TXT_" {
  name    = "google._domainkey.ooni.org"
  records = [join("\"\"", regexall(".{1,255}", local.google_dkim_ooni_org))]
  ttl     = "3600"
  type    = "TXT"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "grafana-ooni-org-_CNAME_" {
  name    = "grafana.ooni.org"
  records = ["monitoring.ooni.org"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "jupyter-ooni-org-_CNAME_" {
  name    = "jupyter.ooni.org"
  records = ["monitoring.ooni.org"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "loghost-ooni-org-_CNAME_" {
  name    = "loghost.ooni.org"
  records = ["monitoring.ooni.org"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "monitoring-ooni-org-_AAAA_" {
  name    = "monitoring.ooni.org"
  records = ["2a01:4f8:162:53e8::2"]
  ttl     = "1799"
  type    = "AAAA"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "monitoring-ooni-org-_A_" {
  name    = "monitoring.ooni.org"
  records = ["5.9.112.244"]
  ttl     = "1799"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "netdata-ooni-org-_CNAME_" {
  name    = "netdata.ooni.org"
  records = ["monitoring.ooni.org"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "ooni-org-_A_" {
  name    = "ooni.org"
  records = ["76.76.21.21"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "ooni-org-_MX_" {
  name    = "ooni.org"
  records = ["1 SMTP.GOOGLE.COM"]
  ttl     = "60"
  type    = "MX"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "ooni-org-_TXT_" {
  name    = "ooni.org"
  records = ["OSSRH-66913", "google-site-verification=a6qQkxsRhS_0ZpxTXyPU4tOa4Jm9ZtSn7EGHJPa4b8c", "twilio-domain-verification=c8ac43e4d3e8476d8459233d7f6a7d46", "v=spf1 include:_spf.google.com include:riseup.net ~all"]
  ttl     = "1799"
  type    = "TXT"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "oonidata-ooni-org-_A_" {
  name    = "oonidata.ooni.org"
  records = ["142.132.254.225"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-by1-ooni-org-_A_" {
  name    = "probe-by1.ooni.org"
  records = ["93.84.114.133"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-hk1-ooni-org-_A_" {
  name    = "probe-hk1.ooni.org"
  records = ["185.74.222.11"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-kg1-ooni-org-_A_" {
  name    = "probe-kg1.ooni.org"
  records = ["91.213.233.204"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-kz1-ooni-org-_A_" {
  name    = "probe-kz1.ooni.org"
  records = ["94.131.2.196"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-ru1-ooni-org-_A_" {
  name    = "probe-ru1.ooni.org"
  records = ["45.144.31.248"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-sa1-ooni-org-_A_" {
  name    = "probe-sa1.ooni.org"
  records = ["185.241.126.49"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-th1-ooni-org-_A_" {
  name    = "probe-th1.ooni.org"
  records = ["27.254.153.219"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-tr1-ooni-org-_A_" {
  name    = "probe-tr1.ooni.org"
  records = ["194.116.190.70"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-ua1-ooni-org-_A_" {
  name    = "probe-ua1.ooni.org"
  records = ["45.137.155.235"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "probe-web-ooni-org-_CNAME_" {
  name    = "probe-web.ooni.org"
  records = ["ooni.github.io"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "prometheus-ooni-org-_CNAME_" {
  name    = "prometheus.ooni.org"
  records = ["monitoring.ooni.org"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "run-ooni-org-_CNAME_" {
  name    = "run.ooni.org"
  records = ["42ef53bfb2ba44cc.vercel-dns-016.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "run-test-ooni-org-_CNAME_" {
  name    = "run.test.ooni.org"
  records = ["42ef53bfb2ba44cc.vercel-dns-016.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "run-v2-ooni-org-_CNAME_" {
  name    = "run-v2.ooni.org"
  records = ["cname.vercel-dns.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "shop-ooni-org-_CNAME_" {
  name    = "shop.ooni.org"
  records = ["shops.myshopify.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "slack-ooni-org-_A_" {
  name    = "slack.ooni.org"
  records = ["37.218.247.98"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "swag-ooni-org-_CNAME_" {
  name    = "swag.ooni.org"
  records = ["shops.myshopify.com"]
  ttl     = "60"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "test-lists-ooni-org-_CNAME_" {
  name    = "test-lists.ooni.org"
  records = ["cname.vercel-dns.com"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "test-lists-test-ooni-org-_CNAME_" {
  name    = "test-lists.test.ooni.org"
  records = ["cname.vercel-dns.com"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "umami-ooni-org-_CNAME_" {
  name    = "umami.ooni.org"
  records = ["xhgyj5se.up.railway.app"]
  ttl     = "60"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "url-prioritization-ooni-org-_CNAME_" {
  name    = "url-prioritization.ooni.org"
  records = ["cname.vercel-dns.com"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "www-ooni-org-_CNAME_" {
  name    = "www.ooni.org"
  records = ["cname.vercel-dns.com"]
  ttl     = "60"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "_amazonses-ooni-io-_TXT_" {
  name    = "_amazonses.ooni.io"
  records = ["azEYpr/7CEF1lHGi/rRg0hGDTOjwBFKFLU47CfHYK4Y="]
  ttl     = "1799"
  type    = "TXT"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "a-collector-ooni-io-_A_" {
  name    = "a.collector.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "a-echo-th-ooni-io-_A_" {
  name    = "a.echo.th.ooni.io"
  records = ["37.218.241.93"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "a-http-th-ooni-io-_A_" {
  name    = "a.http.th.ooni.io"
  records = ["37.218.241.94"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "a-web-connectivity-th-ooni-io-_A_" {
  name    = "a.web-connectivity.th.ooni.io"
  records = ["37.218.245.117"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "acme-redirect-helper-ooni-io-_A_" {
  name    = "acme-redirect-helper.ooni.io"
  records = ["37.218.241.32"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "api-ooni-io-_A_" {
  name    = "api.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "b-collector-ooni-io-_A_" {
  name    = "b.collector.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "b-web-connectivity-th-ooni-io-_A_" {
  name    = "b.web-connectivity.th.ooni.io"
  records = ["37.218.245.117"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "c-collector-ooni-io-_A_" {
  name    = "c.collector.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "c-echo-th-ooni-io-_A_" {
  name    = "c.echo.th.ooni.io"
  records = ["37.218.241.93"]
  ttl     = "1799"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "c-web-connectivity-th-ooni-io-_A_" {
  name    = "c.web-connectivity.th.ooni.io"
  records = ["37.218.245.117"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "collector-ooni-io-_A_" {
  name    = "collector.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "countly-ooni-io-_A_" {
  name    = "countly.ooni.io"
  records = ["167.71.64.109"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "design-ooni-io-_CNAME_" {
  name    = "design.ooni.io"
  records = ["ooni-design.netlify.com"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "dev-ooni-io-_NS_" {
  name    = "dev.ooni.io"
  records = ["ns-1320.awsdns-37.org.", "ns-1722.awsdns-23.co.uk.", "ns-311.awsdns-38.com.", "ns-646.awsdns-16.net."]
  ttl     = "300"
  type    = "NS"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "echoth-ooni-io-_A_" {
  name    = "echoth.ooni.io"
  records = ["37.218.241.93"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "explorer-ooni-io-_CNAME_" {
  name    = "explorer.ooni.io"
  records = ["f462d39237d3f6d3.vercel-dns-016.com"]
  ttl     = "60"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "_dmarc-ooni-io-_TXT_" {
  name    = "_dmarc.ooni.io"
  records = ["v=DMARC1; p=none; rua=mailto:admin@ooni.org"]
  ttl     = "3600"
  type    = "TXT"
  zone_id = local.dns_root_zone_ooni_io
}

# https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/route53_record#records-1
# split each key into 255-character chunks with regexall() and join them with \"\".
resource "aws_route53_record" "google-_domainkey-ooni-io-_TXT_" {
  name    = "google._domainkey.ooni.io"
  records = [join("\"\"", regexall(".{1,255}", local.google_dkim_ooni_io))]
  ttl     = "1799"
  type    = "TXT"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "httpth-ooni-io-_A_" {
  name    = "httpth.ooni.io"
  records = ["37.218.241.94"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "irc-bouncer-service-ooni-io-_A_" {
  name    = "irc-bouncer.service.ooni.io"
  records = ["37.218.240.126"]
  ttl     = "1800"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "jupyter-ooni-io-_A_" {
  name    = "jupyter.ooni.io"
  records = ["37.218.242.67"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "labs-ooni-io-_CNAME_" {
  name    = "labs.ooni.io"
  records = ["cname.vercel-dns.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "measurements-ooni-io-_CNAME_" {
  name    = "measurements.ooni.io"
  records = ["api.ooni.io"]
  ttl     = "1800"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "measurements-beta-ooni-io-_CNAME_" {
  name    = "measurements-beta.ooni.io"
  records = ["api.ooni.io"]
  ttl     = "1800"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "msg-ooni-io-_CNAME_" {
  name    = "msg.ooni.io"
  records = ["cname.vercel-dns.com"]
  ttl     = "1799"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "notify-proteus-ooni-io-_A_" {
  name    = "notify.proteus.ooni.io"
  records = ["37.218.242.67"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ooni-io-_A_" {
  name    = "ooni.io"
  records = ["76.76.21.21"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ooni-io-_MX_" {
  name    = "ooni.io"
  records = ["1 smtp.google.com"]
  ttl     = "300"
  type    = "MX"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ooni-io-_TXT_" {
  name    = "ooni.io"
  records = ["google-site-verification=e9IMJ_PebCn6CXK3_VT1acJkJR0IkKhSMe7Qakyc5sQ", "google-site-verification=iKvYSN7XqzuvT6gBjS6DjGLhwP1uRTPOjlZfOtK8mro", "v=spf1 ip4:37.218.245.43 include:_spf.google.com ~all"]
  ttl     = "1799"
  type    = "TXT"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "prod-ooni-io-_NS_" {
  name    = "prod.ooni.io"
  records = ["ns-1325.awsdns-37.org.", "ns-1738.awsdns-25.co.uk.", "ns-349.awsdns-43.com.", "ns-619.awsdns-13.net."]
  ttl     = "300"
  type    = "NS"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "prometheus-infra-ooni-io-_A_" {
  name    = "prometheus.infra.ooni.io"
  records = ["37.218.245.43"]
  ttl     = "1799"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ps-ooni-io-_A_" {
  name    = "ps.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ps1-ooni-io-_A_" {
  name    = "ps1.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ps2-ooni-io-_A_" {
  name    = "ps2.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ps3-ooni-io-_A_" {
  name    = "ps3.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ps4-ooni-io-_A_" {
  name    = "ps4.ooni.io"
  records = ["162.55.247.208"]
  ttl     = "300"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "run-ooni-io-_CNAME_" {
  name    = "run.ooni.io"
  records = ["cname.vercel-dns.com"]
  ttl     = "60"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "slack-ooni-io-_A_" {
  name    = "slack.ooni.io"
  records = ["37.218.247.98"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "slides-ooni-io-_CNAME_" {
  name    = "slides.ooni.io"
  records = ["ooni-slides.netlify.com"]
  ttl     = "1200"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "test-ooni-io-_NS_" {
  name    = "test.ooni.io"
  records = ["ns-126.awsdns-15.com.", "ns-1348.awsdns-40.org.", "ns-2044.awsdns-63.co.uk.", "ns-615.awsdns-12.net."]
  ttl     = "300"
  type    = "NS"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "www-ooni-io-_CNAME_" {
  name    = "www.ooni.io"
  records = ["cname.vercel-dns.com"]
  ttl     = "300"
  type    = "CNAME"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "ams-ps-ooni-nu-_A_" {
  name    = "ams-ps.ooni.nu"
  records = ["37.218.245.90"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_nu
}

resource "aws_route53_record" "dev-ooni-nu-_NS_" {
  name    = "dev.ooni.nu"
  records = ["ns-1094.awsdns-08.org.", "ns-157.awsdns-19.com.", "ns-1825.awsdns-36.co.uk.", "ns-619.awsdns-13.net."]
  ttl     = "300"
  type    = "NS"
  zone_id = local.dns_root_zone_ooni_nu
}

resource "aws_route53_record" "dnstunnel-ooni-nu-_NS_" {
  name    = "dnstunnel.ooni.nu"
  records = ["ooni.nu"]
  ttl     = "1800"
  type    = "NS"
  zone_id = local.dns_root_zone_ooni_nu
}

resource "aws_route53_record" "doams1-countly-ooni-nu-_A_" {
  name    = "doams1-countly.ooni.nu"
  records = ["167.71.64.109"]
  ttl     = "1799"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_nu
}

resource "aws_route53_record" "mia-echoth-ooni-nu-_A_" {
  name    = "mia-echoth.ooni.nu"
  records = ["37.218.241.93"]
  ttl     = "1799"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_nu
}

resource "aws_route53_record" "mia-httpth-ooni-nu-_A_" {
  name    = "mia-httpth.ooni.nu"
  records = ["37.218.241.94"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_nu
}

resource "aws_route53_record" "prod-ooni-nu-_NS_" {
  name    = "prod.ooni.nu"
  records = ["ns-1507.awsdns-60.org.", "ns-1635.awsdns-12.co.uk.", "ns-54.awsdns-06.com.", "ns-629.awsdns-14.net."]
  ttl     = "300"
  type    = "NS"
  zone_id = local.dns_root_zone_ooni_nu
}

resource "aws_route53_record" "test-ooni-nu-_NS_" {
  name    = "test.ooni.nu"
  records = ["ns-1432.awsdns-51.org.", "ns-1601.awsdns-08.co.uk.", "ns-392.awsdns-49.com.", "ns-840.awsdns-41.net."]
  ttl     = "300"
  type    = "NS"
  zone_id = local.dns_root_zone_ooni_nu
}

resource "aws_route53_record" "openvpn-server1-ooni-io-_A_" {
  name    = "openvpn-server1.ooni.io"
  records = ["37.218.243.98"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "notebook-ooni-org-_A_" {
  name    = "notebook.ooni.org"
  records = ["138.201.19.39"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "datadumps-ooni-io-_A_" {
  name    = "datadumps.ooni.io"
  records = ["138.201.19.39"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_io
}

resource "aws_route53_record" "notebook1-htz-fsn-prod-ooni-nu-_a_" {
  name    = "notebook1.htz-fsn.prod.ooni.nu"
  records = ["138.201.19.39"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_nu
}

resource "aws_route53_record" "data1-htz-fsn-prod-ooni-nu-_a_" {
  name    = "data1.htz-fsn.prod.ooni.nu"
  records = ["142.132.254.225"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_nu
}

resource "aws_route53_record" "data3-htz-fsn-prod-ooni-nu-_A_" {
  name    = "data3.htz-fsn.prod.ooni.nu"
  records = ["168.119.7.188"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_nu
}

resource "aws_route53_record" "clickhouse1-prod-ooni-io-_a_" {
  name    = "clickhouse1.prod.ooni.io"
  records = ["142.132.254.225"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_io
}

resource "aws_route53_record" "clickhouse2-prod-ooni-io-_A_" {
  name    = "clickhouse2.prod.ooni.io"
  records = ["23.88.74.249"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_io
}

resource "aws_route53_record" "clickhouse3-prod-ooni-io-_A_" {
  name    = "clickhouse3.prod.ooni.io"
  records = ["168.119.7.188"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_io
}

resource "aws_route53_record" "airflow-prod-ooni-io-_a_" {
  name    = "airflow.prod.ooni.io"
  records = ["142.132.254.225"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_io
}

resource "aws_route53_record" "_atproto-ooni-org-_TXT_" {
  name    = "_atproto.ooni.org"
  type    = "TXT"
  zone_id = local.dns_root_zone_ooni_org
  ttl     = "60"
  records = ["did=did:plc:4ouqb2j2j377siam2gtot6ge"]
}

resource "aws_route53_record" "openvpn1-htz-fsn-prod-ooni-nu-_A_" {
  name    = "openvpn1.htz-fsn.prod.ooni.nu"
  records = ["49.12.5.142"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_nu
}

resource "aws_route53_record" "openvpn2-htz-fsn-prod-ooni-nu-_A_" {
  name    = "openvpn2.htz-fsn.prod.ooni.nu"
  records = ["128.140.123.158"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_nu
}

resource "aws_route53_record" "ai1-ovh-xrx-prod-ooni-nu-_A_" {
  name    = "research1.ovh-xrx.prod.ooni.nu"
  records = ["217.182.173.80"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_zone_ooni_nu
}

resource "aws_route53_record" "research-ooni-org-_A_" {
  name    = "research.ooni.org"
  records = ["217.182.173.80"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}

resource "aws_route53_record" "id-research-ooni-org-_A_" {
  name    = "id.research.ooni.org"
  records = ["217.182.173.80"]
  ttl     = "60"
  type    = "A"
  zone_id = local.dns_root_zone_ooni_org
}
