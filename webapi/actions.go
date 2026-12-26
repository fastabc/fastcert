package webapi

import "slices"

// Action constants passed to Config.AuthHook and Config.StepUpHook. Hosts can
// register AllActions() into their policy engine (such as fastiam/policy) as
// the single source of truth for certificate management permissions.
const (
	ActionCertificatesList           = "certificates.list"
	ActionCertificatesRead           = "certificates.read"
	ActionCertificatesWrite          = "certificates.write"
	ActionCertificatesDelete         = "certificates.delete"
	ActionCertificatesIssue          = "certificates.issue"
	ActionCertificatesCancel         = "certificates.cancel"
	ActionCertificatesReset          = "certificates.reset"
	ActionCertificatesRollback       = "certificates.rollback"
	ActionCertificatesPreflight      = "certificates.preflight"
	ActionCertificatesRuns           = "certificates.runs"
	ActionCertificatesExportKey      = "certificates.export_key"
	ActionCertificatesEABWrite       = "certificates.eab.write"
	ActionCertificatesPublishTargets = "certificates.publish_targets"
	ActionCertificatesPublish        = "certificates.publish"
	ActionCertificatesPublishKey     = "certificates.publish_key"
	ActionDNSRead                    = "dns.read"
	ActionDNSWrite                   = "dns.write"
	ActionDNSDelete                  = "dns.delete"
	ActionSettingsRead               = "settings.read"
	ActionSettingsWrite              = "settings.write"
	ActionSettingsEABWrite           = "settings.eab.write"
)

var allActions = []string{
	ActionCertificatesList,
	ActionCertificatesRead,
	ActionCertificatesWrite,
	ActionCertificatesDelete,
	ActionCertificatesIssue,
	ActionCertificatesCancel,
	ActionCertificatesReset,
	ActionCertificatesRollback,
	ActionCertificatesPreflight,
	ActionCertificatesRuns,
	ActionCertificatesExportKey,
	ActionCertificatesEABWrite,
	ActionCertificatesPublishTargets,
	ActionCertificatesPublish,
	ActionCertificatesPublishKey,
	ActionDNSRead,
	ActionDNSWrite,
	ActionDNSDelete,
	ActionSettingsRead,
	ActionSettingsWrite,
	ActionSettingsEABWrite,
}

// AllActions returns a copy of all permission action identifiers enforced by webapi.
func AllActions() []string {
	return slices.Clone(allActions)
}
