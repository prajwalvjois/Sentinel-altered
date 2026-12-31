// ============================================================
// DSA IN THIS FILE
//   cost_of turns a probability into the edge cost used by Dijkstra.
//   The scoring formulas give the keys of the priority queues and AVL trees.
// ============================================================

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

// Function: cost_of (Edge Weight for Dijkstra)
// Purpose: cost = -ln(p).
// Logic: Probabilities along a path multiply, but Dijkstra adds. Since
// -ln(a * b) = -ln(a) - ln(b), the smallest sum is the largest product.
// p is limited to 0.01 .. 0.99, so the cost is always positive.
double cost_of(double p) { return -log(clamp_probability(p)); }

// Function: finish_risk (Risk Score)
// Purpose: Weighted sum of six factors, 0..100: the key of the AVL risk index
// and (as 100 - score) of the investigation queue.
void finish_risk(RiskBreakdown *r) {
    double score = 100.0 * (W_SEVERITY * r->severity + W_CRITICALITY * r->criticality + W_REACH * r->reach +
                            W_KEV * r->kev + W_EXPOSURE * r->exposure + W_DOWNSTREAM * r->downstream);
    r->score = round_tenth(score);
    r->action = r->score >= 65 ? "Act" : (r->score >= 40 ? "Attend" : "Track");
}

// Function: vuln_priority (Weakness Priority)
// Purpose: Weighted sum of five factors, 0..100. The weakness queue uses
// 100 - priority as its min-heap key, so the most urgent comes out first.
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
