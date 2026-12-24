# PhiShark 2026 academic dataset access request

## Applicant information

- Applicant name: [Full name]
- Institutional affiliation and department: [University, department]
- Institutional email: [University email]
- Supervisor or faculty sponsor: [Name and institutional email]
- Project: PhishGuard 3.0, Coverage 1 Repair

## Research purpose

We are conducting a non-commercial academic browser security study to improve phishing detection coverage and recall while limiting false positive alerts and computational overhead. We propose a matched comparison of two lightweight classifiers (Plain and Compact) with our existing Frozen B reference. Plain uses page-context and URL lexical features, while Compact additionally uses an existing URLBERT v6 score.

We request access to the PhiShark 2026 release for a dated, independently grouped evaluation of captured URL and page pairs. Our analysis will use inert archived material in an isolated local research environment. No live phishing sites will be contacted.

## Requested data and clarification

- The exact released revision, complete file list, sizes and SHA-256 digests.
- Metadata first: scan identifiers, original URLs, source, capture dates, labeling dates, independent reverification dates, label provenance, artifact availability, and any available campaign, tenant, redirect and template identifiers.
- Confirmation of how and why the 53,591-scan release differs from the 67,502-scan corpus described in the paper.
- Confirmation of available paired original URLs and archived HTML, including capture and rendering provenance.
- Clarification of the permitted research uses under the Data Use Agreement, including local feature extraction, classifier training, numerical model export, temporary derived features, model retention through evaluation and publication of aggregate measurements.

We would appreciate access to the metadata before the full archive so that we can determine whether the release supports the study without transferring unnecessary data.

## Study design

Our planned minimum is 12,000 independent groups, with 2,000 benign and 2,000 phishing groups per role. Proposed UTC capture windows are April 1–20, May 21–June 9 and July 10–31, 2026. The intervening gaps and independent label maturity checks are each at least 30 days.

We will verify provenance, group related domains, tenants, redirects, campaigns, templates and exact or near duplicates across all roles, and exclude known historical training and research overlap. We will use independent group representatives, fixed training and cutoff procedures, and a single held-out evaluation.

## Secure handling

- Store approved data in an access-restricted, isolated local workspace.
- Use archived HTML without executing captured scripts or loading external resources.
- Never submit captured forms, enter credentials, contact observed parties or visit live targets.
- Restrict temporary derivations to the agreed research purpose and retain evidence only within the signed agreement's permitted period.
- Do not redistribute raw data. Publish aggregate research findings and only those derived artifacts explicitly permitted by the agreement.
- Arrange independent oversight of the study inventory, overlap audit and evaluation releases.

## Intended outputs

An academic project report and, if the results justify it, a research paper reporting paired detection coverage, full phishing recall, false positive rates, classification accuracy and computational performance. We will cite the dataset and its authors and describe the limitations of our evaluation.

## Application status

Draft for the applicant and faculty sponsor to review. The provider requires institutional details, manual eligibility review and a signed Data Use Agreement. No application has been submitted.

Official application: https://phishark2026dataset.com/

Reference paper: https://arxiv.org/abs/2608.23199
