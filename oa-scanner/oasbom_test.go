package main

import (
	"context"
	"net/http"
	"oa-scanner/internal/testutil"
	"strings"
	"testing"
)

func TestParseSBOMGenerators(t *testing.T) {
	got, err := parseSBOMGenerators(" OpenArtifact , syft,syft")
	if err != nil || strings.Join(got, ",") != "openartifact,syft" {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"", "trivy", "syft,docker-scout"} {
		if _, err := parseSBOMGenerators(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

// oaSBOMWorker: a hosted image without SBOM; the job carries listing row "row-1".
func oaSBOMWorker(t *testing.T, components int) (*ScannerWorker, *fakeOA, *fakeSBOM, ScanJob) {
	t.Helper()
	w, oa, gen := sbomWorker(t, "hosted")
	oa.oaComponents = map[string]int{"row-1": components}
	oa.oaRowDigest = map[string]string{"row-1": "sha256:" + digestA}
	job := imageJob
	job.RowID = "row-1"
	return w, oa, gen, job
}

func TestOASBOM_UsedFirst(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, job := oaSBOMWorker(t, 12)

	w.triggerScan(context.Background(), job)

	if strings.Join(oa.oaGenerated, ",") != "row-1" || len(oa.oaAttached) != 1 {
		t.Errorf("generated=%v attached=%v", oa.oaGenerated, oa.oaAttached)
	}
	if len(gen.generated) != 0 {
		t.Errorf("syft must not run when the OpenArtifact SBOM works: %v", gen.generated)
	}
	if oa.scanCount() != 1 {
		t.Errorf("scans = %d, want 1", oa.scanCount())
	}
	out := buf.String()
	for _, want := range []string{
		"[INFO]  Generating SBOM with OpenArtifact for your-software-repo/bitbetter/api@2026.11.0 (artifact row-1)",
		"[INFO]  Attached OpenArtifact SBOM to your-software-repo/bitbetter/api@2026.11.0 (12 components",
		"[INFO]  Scan started for your-software-repo/bitbetter/api@2026.11.0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q\n%s", want, out)
		}
	}
}

func TestOASBOM_ReportInGenerateResponse(t *testing.T) {
	w, oa, _, job := oaSBOMWorker(t, 3)
	oa.oaReturnReport = true
	w.triggerScan(context.Background(), job)
	if len(oa.oaAttached) != 1 || oa.scanCount() != 1 {
		t.Errorf("attached=%v scans=%d", oa.oaAttached, oa.scanCount())
	}
}

func TestOASBOM_EmptyFallsBackToSyft(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, job := oaSBOMWorker(t, 0)

	w.triggerScan(context.Background(), job)

	if len(oa.oaAttached) != 0 {
		t.Errorf("an empty SBOM must not be attached: %v", oa.oaAttached)
	}
	if len(gen.generated) != 1 || oa.scanCount() != 1 {
		t.Errorf("syft generated=%v scans=%d", gen.generated, oa.scanCount())
	}
	if !strings.Contains(buf.String(), "OpenArtifact generated an SBOM without components") {
		t.Errorf("missing message\n%s", buf.String())
	}
}

func TestOASBOM_AttachNeedsSecretKey(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, job := oaSBOMWorker(t, 5)
	oa.oaAttachStatus = http.StatusConflict

	w.triggerScan(context.Background(), job)

	if !strings.Contains(buf.String(), "OpenArtifact needs OPENARTIFACT_SECRET_KEY to sign attestations") {
		t.Errorf("missing hint\n%s", buf.String())
	}
	if len(gen.generated) != 1 || oa.scanCount() != 1 {
		t.Errorf("syft should take over: generated=%v scans=%d", gen.generated, oa.scanCount())
	}
}

func TestOASBOM_StillNoSBOMTriesSyft(t *testing.T) {
	buf := testutil.CaptureLog(t)
	w, oa, gen, job := oaSBOMWorker(t, 5)
	oa.oaRowDigest = map[string]string{"row-1": "sha256:" + digestB} // attached to another digest

	w.triggerScan(context.Background(), job)

	if len(oa.oaAttached) != 1 || len(gen.generated) != 1 || oa.scanCount() != 1 {
		t.Errorf("attached=%v syft=%v scans=%d", oa.oaAttached, gen.generated, oa.scanCount())
	}
	if !strings.Contains(buf.String(), "still has no usable SBOM after the openartifact SBOM; trying syft") {
		t.Errorf("missing fallback message\n%s", buf.String())
	}
}

func TestOASBOM_GeneratorOrderConfigurable(t *testing.T) {
	w, oa, gen, job := oaSBOMWorker(t, 5)
	w.cfg.SBOMGenerators = []string{"syft"}

	w.triggerScan(context.Background(), job)

	if len(oa.oaGenerated) != 0 || len(gen.generated) != 1 {
		t.Errorf("OA_SBOM_GENERATORS=syft: openartifact=%v syft=%v", oa.oaGenerated, gen.generated)
	}
}

func TestOASBOM_OncePerRow(t *testing.T) {
	w, oa, _, job := oaSBOMWorker(t, 0)
	w.triggerScan(context.Background(), job)
	other := job
	other.ArtifactID = "sha256:" + digestB // e.g. another platform of the same tag
	oa.noSBOM["sha256:"+digestB] = true
	w.triggerScan(context.Background(), other)

	if len(oa.oaGenerated) != 1 {
		t.Errorf("OpenArtifact generation ran %d times for one listing row, want 1", len(oa.oaGenerated))
	}
}
