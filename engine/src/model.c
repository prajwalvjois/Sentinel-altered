#include "sentinel/model.h"

#include <math.h>

const char *status_name(DeviceStatus s) {
    switch (s) {
        case STATUS_COMPROMISED: return "compromised";
        case STATUS_ISOLATED: return "isolated";
        default: return "normal";
    }
}

double clamp_probability(double p) { return p < 0.01 ? 0.01 : (p > 0.99 ? 0.99 : p); }
double cost_of(double p) { return -log(clamp_probability(p)); }

void finish_risk(RiskBreakdown *r) {
    double score = 100.0 * (W_SEVERITY * r->severity + W_CRITICALITY * r->criticality + W_REACH * r->reach +
                            W_KEV * r->kev + W_EXPOSURE * r->exposure + W_DOWNSTREAM * r->downstream);
    r->score = round_tenth(score);
    r->action = r->score >= 65 ? "Act" : (r->score >= 40 ? "Attend" : "Track");
}

double vuln_priority(double cvss, double criticality, double reach, bool kev, double exposure) {
    return round_tenth(100.0 * (V_CVSS * cvss / 10.0 + V_CRITICALITY * criticality + V_REACH * reach +
                                V_KEV * (kev ? 1.0 : 0.0) + V_EXPOSURE * exposure));
}

const char *severity_band(double cvss) {
    if (cvss >= 9.0) return "Critical";
    if (cvss >= 7.0) return "High";
    if (cvss >= 4.0) return "Medium";
    if (cvss > 0) return "Low";
    return "None";
}
