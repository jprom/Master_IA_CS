import sys, argparse, json, os, requests



def list_files(root=".", exts=None):
    out = []
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            if exts and not any(fn.endswith(e) for e in exts):
                continue
            out.append(os.path.join(dirpath, fn))
    return out

files = list_files("./myrepo", exts=[".py", ".js", ".env"])
print(files)




def ollama_generate(prompt, model="llama3.1:latest"):
    r = requests.post(
        "http://localhost:11434/api/generate",
        json={"model": model, "prompt": prompt, "stream": False}
    )
    r.raise_for_status()
    return r.json()["response"]

with open("./Modulo_6/Tarea_2/app.py", "r", encoding="utf-8", errors="ignore") as f:
    content = f.read()





def main():
    resp = ollama_generate(f"Analize the files and detect if there is any secret, password, API, or sensitive data:\n\n{content}")
    print(resp)
    

# sys.exit(1 if bad else 0)