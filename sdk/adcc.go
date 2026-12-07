package main

import (
    "encoding/base64"
    "encoding/json"
    "errors"
    "io"
    "net"
    "os"
    "time"
)

func adccRPC(operation string, arguments map[string]any) (map[string]any, error) {
    path, token := os.Getenv("ADCC_RPC_SOCKET"), os.Getenv("ADCC_RPC_TOKEN")
    if path == "" || token == "" { return nil, errors.New("this run has no scoped network capability") }
    arguments["operation"], arguments["token"] = operation, token
    data, err := json.Marshal(arguments)
    if err != nil { return nil, err }
    if len(data) > 98303 { return nil, errors.New("request exceeds 96 KiB") }
    connection, err := net.DialTimeout("unix", path, 30*time.Second)
    if err != nil { return nil, err }; defer connection.Close()
    connection.SetDeadline(time.Now().Add(30*time.Second))
    if _, err = connection.Write(append(data, '\n')); err != nil { return nil, err }
    var response struct { OK bool `json:"ok"`; Error string `json:"error"`; Result map[string]any `json:"result"` }
    if err = json.NewDecoder(io.LimitReader(connection, 1500000)).Decode(&response); err != nil { return nil, err }
    if !response.OK { return nil, errors.New(response.Error) }
    return response.Result, nil
}

func adccHTTP(method, url string, body any) (int, []byte, error) {
    args := map[string]any{"method":method, "url":url}
    if body != nil { args["json"] = body }
    response, err := adccRPC("http", args)
    if err != nil { return 0, nil, err }
    content, err := base64.StdEncoding.DecodeString(response["body_b64"].(string))
    return int(response["status"].(float64)), content, err
}

func adccTCP(host string, port int, payload []byte) ([]byte, error) {
    response, err := adccRPC("tcp", map[string]any{"host":host,"port":port,"payload_b64":base64.StdEncoding.EncodeToString(payload)})
    if err != nil { return nil, err }
    return base64.StdEncoding.DecodeString(response["data_b64"].(string))
}
