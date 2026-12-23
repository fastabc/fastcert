module github.com/fastabc/fastcert/cmd/fastcert

go 1.26.0

require (
	github.com/fastabc/fastcert v0.0.0
	github.com/fastabc/fastcert/dns/libdns v0.0.0
	github.com/fastabc/fastcert/dns/libdns/azure v0.0.0
	github.com/fastabc/fastcert/dns/libdns/googleclouddns v0.0.0
	github.com/fastabc/fastcert/dns/libdns/linode v0.0.0
	github.com/fastabc/fastcert/dns/libdns/netlify v0.0.0
	github.com/fastabc/fastcert/dns/libdns/oraclecloud v0.0.0
	github.com/fastabc/fastcert/dns/libdns/route53 v0.0.0
	github.com/fastabc/fastcert/dns/prop v0.0.0
	github.com/fastabc/fastcert/issuer/xacme v0.0.0
	github.com/fastabc/fastconf v1.9.0
	github.com/fastabc/fastkit v0.1.0-alpha.1
)

require (
	cloud.google.com/go/auth v0.16.1 // indirect
	cloud.google.com/go/auth/oauth2adapt v0.2.8 // indirect
	cloud.google.com/go/compute/metadata v0.6.0 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/azcore v1.24.0 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/azidentity v1.15.0 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/internal v1.13.0 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/dns/armdns v1.2.0 // indirect
	github.com/AzureAD/microsoft-authentication-library-for-go v1.10.1 // indirect
	github.com/BurntSushi/toml v1.6.0 // indirect
	github.com/PuerkitoBio/purell v1.1.1 // indirect
	github.com/PuerkitoBio/urlesc v0.0.0-20170810143723-de5bf2ad4578 // indirect
	github.com/asaskevich/govalidator v0.0.0-20200907205600-7a23bdc65eef // indirect
	github.com/aws/aws-sdk-go-v2 v1.48.0 // indirect
	github.com/aws/aws-sdk-go-v2/config v1.33.18 // indirect
	github.com/aws/aws-sdk-go-v2/credentials v1.21.0 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.9 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.12 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.12 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.25 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.12 // indirect
	github.com/aws/aws-sdk-go-v2/service/route53 v1.70.10 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.13.1 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.39.5 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.44.5 // indirect
	github.com/aws/aws-sdk-go-v2/service/sts v1.52.0 // indirect
	github.com/aws/smithy-go v1.28.9 // indirect
	github.com/felixge/httpsnoop v1.0.4 // indirect
	github.com/fsnotify/fsnotify v1.10.1 // indirect
	github.com/go-logr/logr v1.4.2 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/go-openapi/analysis v0.19.16 // indirect
	github.com/go-openapi/errors v0.19.9 // indirect
	github.com/go-openapi/jsonpointer v0.19.5 // indirect
	github.com/go-openapi/jsonreference v0.19.5 // indirect
	github.com/go-openapi/loads v0.20.0 // indirect
	github.com/go-openapi/runtime v0.19.24 // indirect
	github.com/go-openapi/spec v0.20.0 // indirect
	github.com/go-openapi/strfmt v0.19.11 // indirect
	github.com/go-openapi/swag v0.19.12 // indirect
	github.com/go-openapi/validate v0.20.0 // indirect
	github.com/go-resty/resty/v2 v2.16.5 // indirect
	github.com/go-stack/stack v1.8.0 // indirect
	github.com/gofrs/flock v0.10.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/google/go-querystring v1.1.0 // indirect
	github.com/google/s2a-go v0.1.9 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/googleapis/enterprise-certificate-proxy v0.3.6 // indirect
	github.com/googleapis/gax-go/v2 v2.14.1 // indirect
	github.com/josharian/intern v1.0.0 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/libdns/acmedns v0.5.0 // indirect
	github.com/libdns/alidns v1.0.7 // indirect
	github.com/libdns/azure v0.6.0 // indirect
	github.com/libdns/cloudflare v0.2.2 // indirect
	github.com/libdns/cloudns v1.2.0 // indirect
	github.com/libdns/duckdns v0.3.0 // indirect
	github.com/libdns/dynv6 v1.1.1 // indirect
	github.com/libdns/easydns v1.1.1 // indirect
	github.com/libdns/edgeone v1.0.3 // indirect
	github.com/libdns/gandi v1.2.1 // indirect
	github.com/libdns/godaddy v1.1.0 // indirect
	github.com/libdns/googleclouddns v1.2.0 // indirect
	github.com/libdns/he v1.2.2 // indirect
	github.com/libdns/hetzner v1.0.0 // indirect
	github.com/libdns/huaweicloud v1.0.1 // indirect
	github.com/libdns/ionos v1.3.0 // indirect
	github.com/libdns/libdns v1.1.1 // indirect
	github.com/libdns/linode v0.5.0 // indirect
	github.com/libdns/namecheap v1.0.0 // indirect
	github.com/libdns/namesilo v1.1.1 // indirect
	github.com/libdns/netcup v1.0.0 // indirect
	github.com/libdns/netlify v1.2.0 // indirect
	github.com/libdns/oraclecloud v1.1.2 // indirect
	github.com/libdns/porkbun v1.1.0 // indirect
	github.com/libdns/powerdns v0.1.4 // indirect
	github.com/libdns/rfc2136 v1.0.1 // indirect
	github.com/libdns/route53 v1.6.3 // indirect
	github.com/libdns/spaceship v1.0.0 // indirect
	github.com/libdns/tencentcloud v1.4.3 // indirect
	github.com/libdns/unifi v1.1.0 // indirect
	github.com/libdns/vercel v0.1.0 // indirect
	github.com/libdns/volcengine v0.0.1 // indirect
	github.com/libdns/westcn v1.0.2 // indirect
	github.com/linode/linodego v1.56.0 // indirect
	github.com/mailru/easyjson v0.7.6 // indirect
	github.com/miekg/dns v1.1.73 // indirect
	github.com/mitchellh/mapstructure v1.4.0 // indirect
	github.com/mittwald/go-powerdns v0.6.6 // indirect
	github.com/netlify/open-api/v2 v2.40.0 // indirect
	github.com/oracle/oci-go-sdk/v65 v65.109.2 // indirect
	github.com/pkg/browser v0.0.0-20240102092130-5ac0b6a4141c // indirect
	github.com/sony/gobreaker v0.5.0 // indirect
	github.com/youmark/pkcs8 v0.0.0-20240726163527-a2c0da244d78 // indirect
	go.mongodb.org/mongo-driver v1.4.4 // indirect
	go.opentelemetry.io/auto/sdk v1.1.0 // indirect
	go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp v0.60.0 // indirect
	go.opentelemetry.io/otel v1.35.0 // indirect
	go.opentelemetry.io/otel/metric v1.35.0 // indirect
	go.opentelemetry.io/otel/trace v1.35.0 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/oauth2 v0.30.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	google.golang.org/api v0.233.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20250505200425-f936aa4a68b2 // indirect
	google.golang.org/grpc v1.72.0 // indirect
	google.golang.org/protobuf v1.36.6 // indirect
	gopkg.in/ini.v1 v1.68.0 // indirect
	gopkg.in/yaml.v2 v2.4.0 // indirect
)

replace github.com/fastabc/fastcert => ../..

replace github.com/fastabc/fastcert/dns/libdns => ../../dns/libdns

replace github.com/fastabc/fastcert/dns/libdns/azure => ../../dns/libdns/azure

replace github.com/fastabc/fastcert/dns/libdns/googleclouddns => ../../dns/libdns/googleclouddns

replace github.com/fastabc/fastcert/dns/libdns/linode => ../../dns/libdns/linode

replace github.com/fastabc/fastcert/dns/libdns/netlify => ../../dns/libdns/netlify

replace github.com/fastabc/fastcert/dns/libdns/oraclecloud => ../../dns/libdns/oraclecloud

replace github.com/fastabc/fastcert/dns/libdns/route53 => ../../dns/libdns/route53

replace github.com/fastabc/fastcert/dns/prop => ../../dns/prop

replace github.com/fastabc/fastcert/issuer/xacme => ../../issuer/xacme
