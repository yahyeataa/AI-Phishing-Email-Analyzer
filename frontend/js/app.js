/**
 * Main application controller: handles paste/upload input and /api/analyze requests.
 */

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("analyze-form");
  const rawEmailInput = document.getElementById("raw-email");
  const fileInput = document.getElementById("eml-file");
  const dropZone = document.getElementById("drop-zone");
  const fileLabel = document.getElementById("file-label");
  const clearBtn = document.getElementById("clear-btn");

  let selectedFile = null;

  function setSelectedFile(file) {
    selectedFile = file;
    if (file) {
      fileLabel.textContent = `Selected file: ${file.name}`;
    } else {
      fileLabel.innerHTML = 'Drop an <strong>.eml</strong> file here or <span class="link-text">browse</span>';
    }
  }

  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });

  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });

  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("drag-over");
  });

  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    const files = e.dataTransfer?.files;
    if (files && files.length > 0) {
      setSelectedFile(files[0]);
    }
  });

  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files.length > 0) {
      setSelectedFile(fileInput.files[0]);
    }
  });

  clearBtn.addEventListener("click", () => {
    rawEmailInput.value = "";
    fileInput.value = "";
    setSelectedFile(null);
    UI.clearError();
    UI.hideResult();
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    UI.clearError();

    const rawText = rawEmailInput.value.trim();
    if (!selectedFile && !rawText) {
      UI.showError("Please paste a raw email or select an .eml file to analyze.");
      return;
    }

    UI.setLoading(true);
    try {
      let response;
      if (selectedFile) {
        const formData = new FormData();
        formData.append("file", selectedFile);
        response = await fetch("/api/analyze", {
          method: "POST",
          body: formData,
        });
      } else {
        response = await fetch("/api/analyze", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ raw_email: rawText }),
        });
      }

      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        UI.showError(payload.detail || `Request failed with status ${response.status}.`);
        return;
      }

      UI.renderResult(payload);
    } catch (err) {
      UI.showError(`Network error: ${err instanceof Error ? err.message : "Unable to reach server."}`);
    } finally {
      UI.setLoading(false);
    }
  });
});
