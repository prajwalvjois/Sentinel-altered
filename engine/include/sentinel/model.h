/* model.h - domain records (devices, vulnerabilities, connections) and the
 * transparent scoring formulas. Every number Sentinel shows is computed from
 * inputs that are themselves visible in the UI. */
#ifndef SENTINEL_MODEL_H
#define SENTINEL_MODEL_H

#include "sentinel/util.h"

#include <limits.h>

/* --------------------------------------------------------- vulnerabilities
 * A catalogue entry. Real CVEs carry their NVD CVSS v3.x base score; entries
 * with synthetic == true are configuration weaknesses whose severity is
 * analyst-assigned on the same 0-10 scale. */
typedef struct {
    const char *id;   /* "CVE-2021-44228" or "SNT-CFG-001" */
    const char *name; /* "Log4Shell" */
    const char *product;
    double cvss;           /* 0..10 */
    bool kev;              /* in CISA Known Exploited Vulnerabilities */
    double epss;           /* illustrative only, labelled as such in the UI */
    const char *service;   /* protocol it is reachable over, "LOCAL" if none */
    const char *technique; /* MITRE ATT&CK technique id */
    const char *summary;
    bool synthetic;
} VulnDef;

extern const VulnDef k_catalogue[];
extern const int k_catalogue_size;

/* One vulnerability present on one device. */
typedef struct {
    int id;
    int device; /* vertex id */
    int def;    /* index into k_catalogue */
    bool patched;
    bool alive;
} VulnRecord;

/* ----------------------------------------------------------------- devices */
typedef enum { STATUS_NORMAL, STATUS_COMPROMISED, STATUS_ISOLATED } DeviceStatus;
const char *status_name(DeviceStatus s);

typedef struct {
    int vid;        /* graph vertex id */
    char *id;       /* "DC-01" */
    char *name;     /* "Primary domain controller" */
    char *hostname; /* "dc01.corp.northwind.local" */
    char *ip;       /* "10.20.0.10" */
    char *type;     /* workstation, server, auth, database, ... */
    char *segment;  /* segment key */
    char *os;
    char *owner;
    char *role;      /* one-line description of what it does */
    int criticality; /* 1 (low) .. 5 (crown jewel) */
    double exposure; /* 0..1 (1 = internet facing) */
    bool hardened;   /* MFA / EDR enforced */
    DeviceStatus status;
    double x, y;  /* deterministic layout position */
    IntVec vulns; /* VulnRecord ids */
    int risk_key; /* score x 10 stored in the AVL risk index, or RISK_UNSET */
    bool alive;
    bool user_added;
} Device;

#define RISK_UNSET INT_MIN

/* ------------------------------------------------------------- connections */
typedef struct {
    const char *protocol;
    double base_p; /* success probability of a hop before vulnerabilities */
    const char *technique;
    const char *meaning;
} ProtocolInfo;

extern const ProtocolInfo k_protocols[];
extern const int k_protocol_count;
const ProtocolInfo *protocol_info(const char *protocol); /* NULL if unknown */

typedef struct {
    int id;
    int from, to;         /* vertex ids */
    const char *protocol; /* points into k_protocols */
    char *technique;      /* ATT&CK id */
    const char *via;      /* control point crossed ("" = same segment); borrowed */
    double base_p;        /* probability before vulnerabilities / hardening */
    bool user_disabled;   /* disabled by an intervention or the user */
    bool inspected;       /* crosses a newly added inspection firewall */
    bool alive;
    /* Derived: recomputed whenever the network changes. */
    double p, cost;
    int enabling_vuln; /* VulnRecord id that raised p, or -1 */
} Connection;

typedef struct {
    const char *key, *name, *description;
    double x, y, w, h; /* zone rectangle in layout space */
    int trust;         /* 0 = untrusted .. 4 = most trusted */
} Segment;

extern const Segment k_segments[];
extern const int k_segment_count;
const Segment *segment_find(const char *key); /* NULL if unknown */

/* ---------------------------------------------------------------- formulas
 * Weights sum to 1. Named so the docs and the UI quote the same values. */
#define W_SEVERITY 0.30
#define W_CRITICALITY 0.20
#define W_REACH 0.20
#define W_KEV 0.10
#define W_EXPOSURE 0.10
#define W_DOWNSTREAM 0.10

#define V_CVSS 0.40
#define V_CRITICALITY 0.20
#define V_REACH 0.20
#define V_KEV 0.10
#define V_EXPOSURE 0.10

typedef struct {
    double severity;    /* S: max open CVSS / 10 */
    double criticality; /* C: criticality / 5 */
    double reach;       /* R: exp(-cheapest cost from the compromised set) */
    double kev;         /* K: 1 if an open KEV vulnerability exists */
    double exposure;    /* E: exposure 0..1 */
    double downstream;  /* D: fraction of the network this device can reach */
    double score;       /* 0..100 */
    const char *action; /* Act / Attend / Track */
} RiskBreakdown;

double clamp_probability(double p);
/* Edge cost used by Dijkstra. Summing -ln(p) along a path = -ln(product of p),
 * so the minimum-cost path is the MOST PROBABLE path, and exp(-cost) recovers
 * its estimated success probability. */
double cost_of(double p);
void finish_risk(RiskBreakdown *r); /* fills score and action from the factors */
double vuln_priority(double cvss, double criticality, double reach, bool kev, double exposure);
const char *severity_band(double cvss);

#endif
