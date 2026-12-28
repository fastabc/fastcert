package httpapi

import "net/http"

// RouteDescriptor is the neutral contract for one management endpoint. Action
// and RequiresStepUp are its unconditional admission checks; operations on
// EAB credentials, certificate objects and key-bearing targets also perform
// contextual checks in the handler. Metadata neither grants access nor makes
// an operation eligible for proxying. Hosts must explicitly allow operations.
type RouteDescriptor struct {
	Method         string
	Path           string // relative to the host's mount
	OperationID    string
	Action         string
	Mutates        bool // changes domain state, not inferred from the HTTP method
	RequiresStepUp bool
}

type registeredRoute struct {
	RouteDescriptor
	serve func(*api, http.ResponseWriter, *http.Request)
}

var registry = [...]registeredRoute{
	{RouteDescriptor{http.MethodGet, "/certificates", "listFastCertCertificates", ActionCertificatesList, false, false}, (*api).listCertificates},
	{RouteDescriptor{http.MethodPost, "/certificates", "createFastCertCertificate", ActionCertificatesWrite, true, false}, (*api).createCertificate},
	{RouteDescriptor{http.MethodPost, "/certificates/renew-due", "renewDueFastCertCertificates", ActionCertificatesIssue, true, false}, (*api).renewDue},
	{RouteDescriptor{http.MethodPost, "/certificates/preflight", "preflightFastCertCertificate", ActionCertificatesPreflight, false, false}, (*api).preflight},
	{RouteDescriptor{http.MethodGet, "/certificates/{id}", "getFastCertCertificate", ActionCertificatesRead, false, false}, (*api).getCertificate},
	{RouteDescriptor{http.MethodPut, "/certificates/{id}", "updateFastCertCertificate", ActionCertificatesWrite, true, false}, (*api).updateCertificate},
	{RouteDescriptor{http.MethodDelete, "/certificates/{id}", "deleteFastCertCertificate", ActionCertificatesDelete, true, false}, (*api).deleteCertificate},
	{RouteDescriptor{http.MethodPost, "/certificates/{id}/issue", "issueFastCertCertificate", ActionCertificatesIssue, true, false}, (*api).startOperation},
	{RouteDescriptor{http.MethodPost, "/certificates/{id}/cancel", "cancelFastCertOperation", ActionCertificatesCancel, true, false}, (*api).cancelOperation},
	{RouteDescriptor{http.MethodPost, "/certificates/{id}/reset", "resetFastCertCertificate", ActionCertificatesReset, true, false}, (*api).resetCertificate},
	{RouteDescriptor{http.MethodGet, "/certificates/{id}/bundle", "getFastCertBundle", ActionCertificatesRead, false, false}, (*api).getBundle},
	{RouteDescriptor{http.MethodGet, "/certificates/{id}/versions", "listFastCertBundleVersions", ActionCertificatesRead, false, false}, (*api).listBundleVersions},
	{RouteDescriptor{http.MethodGet, "/certificates/{id}/versions/{generation}/bundle", "getFastCertBundleVersion", ActionCertificatesRead, false, false}, (*api).getBundleVersion},
	{RouteDescriptor{http.MethodPost, "/certificates/{id}/versions/{generation}/rollback", "rollbackFastCertBundleVersion", ActionCertificatesRollback, true, false}, (*api).rollbackBundleVersion},
	{RouteDescriptor{http.MethodPost, "/certificates/{id}/export-key", "exportFastCertKey", ActionCertificatesExportKey, false, true}, (*api).exportKey},
	{RouteDescriptor{http.MethodGet, "/certificates/{id}/publish-targets", "listFastCertPublishTargets", ActionCertificatesPublishTargets, false, false}, (*api).listPublishTargets},
	{RouteDescriptor{http.MethodPost, "/certificates/{id}/publish", "publishFastCertCertificate", ActionCertificatesPublish, true, false}, (*api).publish},
	{RouteDescriptor{http.MethodGet, "/certificates/{id}/operations", "listFastCertOperations", ActionCertificatesOperations, false, false}, (*api).listOperations},
	{RouteDescriptor{http.MethodGet, "/certificates/{id}/operations/{operationId}", "getFastCertOperation", ActionCertificatesOperations, false, false}, (*api).getOperation},
	{RouteDescriptor{http.MethodGet, "/certificates/{id}/operations/{operationId}/events", "streamFastCertOperationEvents", ActionCertificatesOperations, false, false}, (*api).streamEvents},
	{RouteDescriptor{http.MethodGet, "/dns/providers", "listFastCertDNSProviders", ActionDNSRead, false, false}, (*api).listDNSProviders},
	{RouteDescriptor{http.MethodGet, "/dns/credentials", "listFastCertDNSCredentials", ActionDNSRead, false, false}, (*api).listDNSCredentials},
	{RouteDescriptor{http.MethodPost, "/dns/credentials", "createFastCertDNSCredential", ActionDNSWrite, true, false}, (*api).createDNSCredential},
	{RouteDescriptor{http.MethodPut, "/dns/credentials/{id}", "updateFastCertDNSCredential", ActionDNSWrite, true, false}, (*api).updateDNSCredential},
	{RouteDescriptor{http.MethodDelete, "/dns/credentials/{id}", "deleteFastCertDNSCredential", ActionDNSDelete, true, false}, (*api).deleteDNSCredential},
	{RouteDescriptor{http.MethodGet, "/settings", "getFastCertSettings", ActionSettingsRead, false, false}, (*api).getSettings},
	{RouteDescriptor{http.MethodPut, "/settings", "updateFastCertSettings", ActionSettingsWrite, true, false}, (*api).updateSettings},
}

// Routes returns a detached copy of the same registry served by NewHandler.
func Routes() []RouteDescriptor {
	out := make([]RouteDescriptor, 0, len(registry))
	for _, route := range registry {
		out = append(out, route.RouteDescriptor)
	}
	return out
}
