import http from "k6/http";
import { sleep } from "k6";

export let options = {
  vus: 10, // jumlah virtual user
  duration: "10s", // durasi test
};

export default function () {
  const url = "http://localhost:8080/";
  const payload = JSON.stringify({
    username: "testuser",
    password: "123456",
  });

  const params = {
    headers: {
      "Content-Type": "application/json",
    },
  };

  // simpan response
  let res = http.post(url, payload, params);

  // tampilkan status & body
  console.log("Status:", res.status);
  console.log("Body:", res.body);

  sleep(1);
}
