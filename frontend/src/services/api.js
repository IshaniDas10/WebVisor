
const API_BASE_URL = "/api";

export async function scanWebsite(url) {
  const response = await fetch(`${API_BASE_URL}/scan`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ url }),
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error(data.error || "Unable to complete the scan.");
  }

  return data;
}
