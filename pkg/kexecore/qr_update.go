package kexecore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/makiuchi-d/gozxing"
	zxqr "github.com/makiuchi-d/gozxing/qrcode"
	goqr "github.com/skip2/go-qrcode"
)

const (
	githubLatestReleaseAPI = "https://api.github.com/repos/Kolorite/kexe-client/releases/latest"
	githubRepoURLPrefix    = "https://github.com/Kolorite/kexe-client"
)

type UpdateInfo struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	HasUpdate bool   `json:"has_update"`
	URL       string `json:"url"`
}

func generateQRDataURL(content string) (string, error) {
	png, err := goqr.Encode(content, goqr.Medium, 300)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(png), nil
}

func decodeQRImage(r io.Reader) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 8<<20))
	if err != nil {
		return "", err
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return "", fmt.Errorf("invalid image: %w", err)
	}
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return "", err
	}
	hints := map[gozxing.DecodeHintType]interface{}{
		gozxing.DecodeHintType_TRY_HARDER: true,
	}
	res, err := zxqr.NewQRCodeReader().Decode(bmp, hints)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(res.GetText()), nil
}

func parseSemverParts(v string) [3]int {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if idx := strings.IndexAny(v, "-+"); idx != -1 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(strings.TrimSpace(parts[i])); err == nil {
			out[i] = n
		}
	}
	return out
}

func compareSemver(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func isAllowedExternalURL(raw string) bool {
	u := strings.TrimSpace(raw)
	return strings.HasPrefix(u, githubRepoURLPrefix)
}

func checkGithubUpdate(currentVer string, dialCtx func(ctx context.Context, network, addr string) (net.Conn, error)) (*UpdateInfo, error) {
	tr := &http.Transport{
		DisableKeepAlives: true,
	}
	if dialCtx != nil {
		tr.DialContext = dialCtx
	}
	cl := &http.Client{
		Timeout:   8 * time.Second,
		Transport: tr,
	}
	req, err := http.NewRequest(http.MethodGet, githubLatestReleaseAPI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "KEXE/"+currentVer)

	resp, err := cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github status %d", resp.StatusCode)
	}

	var parsed struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	latest := strings.TrimPrefix(strings.TrimSpace(parsed.TagName), "v")
	if latest == "" {
		return nil, errors.New("empty release tag")
	}
	dlURL := strings.TrimSpace(parsed.HTMLURL)
	if !isAllowedExternalURL(dlURL) {
		dlURL = githubRepoURLPrefix + "/releases/latest"
	}
	return &UpdateInfo{
		Current:   currentVer,
		Latest:    latest,
		HasUpdate: compareSemver(currentVer, latest) < 0,
		URL:       dlURL,
	}, nil
}
