/* enc-face - the camera part of face unlock (beta). A separate program, so that
 * enc itself does not need OpenCV and the camera code never sees a secret.
 *
 *   enc-face enroll    look at the camera, write a face template to stdout
 *   enc-face check     read a template from stdin and compare
 *
 * check wants one face that matches all the time and blinks: eyes open, closed,
 * open again. This stops a simple printed photo. It does NOT stop a video.
 * No picture is ever stored or sent. Exit codes are in src/face.h. */
#include <cerrno>
#include <chrono>
#include <climits>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <vector>

#include <opencv2/core.hpp>
#include <opencv2/core/utils/logger.hpp>
#include <opencv2/dnn.hpp>
#include <opencv2/imgproc.hpp>
#include <opencv2/objdetect.hpp>
#include <opencv2/videoio.hpp>

#include "face.h"

namespace {

constexpr int SAMPLES = 5;    /* pictures in a template */
constexpr int FEATURES = 128; /* numbers per picture, made by SFace */
static_assert(FACE_TEMPLATE_LEN == SAMPLES * FEATURES * sizeof(float),
              "face.h must agree");

/* How alike two faces are, from -1 to 1. The makers of SFace suggest 0.363;
 * stricter is better for opening a vault. Closed eyes look a bit different. */
constexpr double SAME_FACE = 0.45, SAME_FACE_BLINKING = 0.363;
constexpr float EYES_OPEN = 0.42F, EYES_CLOSED = 0.2F; /* average of both */
constexpr double EYE_CHANGED = 0.68; /* closed eyes look at most this alike */
constexpr double SAME_SHAPE = 0.08; /* a tilted photo gets flatter, a face not */
constexpr double MIN_FACE = 90;           /* pixels: closer to the camera */
constexpr double CHECK_MS = 12000, ENROLL_MS = 30000;
constexpr double MAX_GAP_MS = 400;        /* the face may not be away longer */
constexpr double MIN_BLINK_MS = 50, MAX_BLINK_MS = 1500;

struct problem {
    int code;
};

enum eyes { OPEN, CLOSED, UNSURE };

struct seen {
    double ms = 0;
    cv::Mat feature;
    cv::Point2f middle; /* between the eyes */
    float width = 0;
    double shape = 0; /* eyes to mouth, compared to eye to eye */
    eyes state = UNSURE;
    cv::Mat eye[2]; /* grey, 48 x 48, level */
};

std::string models_dir()
{
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (n <= 0)
        throw problem{FACE_NO_MODELS};
    std::string dir(exe, static_cast<size_t>(n));
    dir.resize(dir.rfind('/'));
    /* in the build folder, or installed */
    for (const char *place : {"/face-models/", "/../share/enc/face-models/"})
        if (access((dir + place + "sface.onnx").c_str(), R_OK) == 0)
            return dir + place;
    throw problem{FACE_NO_MODELS};
}

class watcher {
public:
    watcher()
    {
        std::string dir = models_dir();
        detector = cv::FaceDetectorYN::create(dir + "yunet.onnx", "",
                                              cv::Size(320, 320), 0.8F);
        recognizer = cv::FaceRecognizerSF::create(dir + "sface.onnx", "");
        eye_net = cv::dnn::readNetFromONNX(dir + "eye.onnx");
#ifdef FACE_TEST_VIDEO /* only for tests: a video file instead of a camera */
        cv::setNumThreads(1); /* the tests run many at once */
        const char *file = getenv("ENC_FACE_VIDEO");
        camera.open(file != nullptr ? file : "");
#else
        const char *number = getenv("ENC_CAMERA"); /* 1 means /dev/video1 */
        camera.open(number != nullptr ? atoi(number) : 0, cv::CAP_V4L2);
        camera.set(cv::CAP_PROP_FRAME_WIDTH, 640);
        camera.set(cv::CAP_PROP_FRAME_HEIGHT, 480);
#endif
        if (!camera.isOpened())
            throw problem{FACE_NO_CAMERA};
    }

    /* Look at the next picture. Returns how many faces are in it; s is only
     * filled in when there is exactly one, close enough. */
    int next(seen &s)
    {
        cv::Mat frame, faces, aligned;
        if (!camera.read(frame) || frame.empty())
            throw problem{FACE_NO_CAMERA};
        s = seen();
        s.ms = now();
        detector->setInputSize(frame.size());
        detector->detect(frame, faces);
        if (faces.rows != 1 || faces.at<float>(0, 2) < MIN_FACE)
            return faces.rows > 1 ? faces.rows : 0;

        const float *f = faces.ptr<float>(0);
        cv::Point2f a(f[4], f[5]), b(f[6], f[7]); /* the eyes */
        s.middle = (a + b) * 0.5F;
        s.width = f[2];
        cv::Point2f down = cv::Point2f(f[10] + f[12], f[11] + f[13]) * 0.5F -
                           s.middle;
        s.shape = std::hypot(down.x, down.y) /
                  std::max(std::hypot(b.x - a.x, b.y - a.y), 1.0F);
        recognizer->alignCrop(frame, faces.row(0), aligned);
        recognizer->feature(aligned, s.feature);
        s.feature = s.feature.clone();

        float open_a = how_open(frame, a, b - a), open_b = how_open(frame, b, b - a);
        float both = (open_a + open_b) / 2;
        s.state = both > EYES_OPEN ? OPEN : both < EYES_CLOSED ? CLOSED : UNSURE;
        s.eye[0] = cut_eye(frame, a, b - a);
        s.eye[1] = cut_eye(frame, b, b - a);
#ifdef FACE_TEST_VIDEO
        if (getenv("ENC_FACE_TRACE") != nullptr)
            fprintf(stderr, "%6.0f ms  eyes %.2f %.2f\n", s.ms, open_a, open_b);
#endif
        return 1;
    }

    double alike(const cv::Mat &a, const cv::Mat &b)
    {
        return recognizer->match(a, b, cv::FaceRecognizerSF::FR_COSINE);
    }

    double now()
    {
#ifdef FACE_TEST_VIDEO
        return camera.get(cv::CAP_PROP_POS_MSEC);
#else
        using namespace std::chrono;
        return duration<double, std::milli>(
                   steady_clock::now().time_since_epoch()).count();
#endif
    }

private:
    /* Cut out an eye, level whichever way the head leans, as a square of size
     * pixels. across goes from one eye to the other, zoom is the width of the
     * square compared to that. */
    static cv::Mat cut(const cv::Mat &frame, cv::Point2f eye,
                       cv::Point2f across, int size, double zoom, double dx,
                       double dy)
    {
        double width = std::max(std::hypot(across.x, across.y) * zoom, 1.0);
        double angle = std::atan2(across.y, across.x) * 180 / CV_PI;
        cv::Mat turn = cv::getRotationMatrix2D(eye, angle, size / width), out;
        turn.at<double>(0, 2) += size * (0.5 + dx) - eye.x;
        turn.at<double>(1, 2) += size * (0.5 + dy) - eye.y;
        cv::warpAffine(frame, out, turn, cv::Size(size, size), cv::INTER_AREA,
                       cv::BORDER_REPLICATE);
        return out;
    }

    static cv::Mat cut_eye(const cv::Mat &frame, cv::Point2f eye,
                           cv::Point2f across)
    {
        cv::Mat grey;
        cv::cvtColor(cut(frame, eye, across, 48, 0.75, 0, 0), grey,
                     cv::COLOR_BGR2GRAY);
        return grey;
    }

    /* 1 = this eye is open, 0 = closed. One look is often wrong, for example
     * with glasses, so this is the average of 16 slightly different ones. */
    float how_open(const cv::Mat &frame, cv::Point2f eye, cv::Point2f across)
    {
        float sum = 0;
        for (double zoom : {0.6, 0.7, 0.8, 0.9})
            for (double dx : {-0.06, 0.06})
                for (double dy : {-0.05, 0.05}) {
                    eye_net.setInput(cv::dnn::blobFromImage(
                        cut(frame, eye, across, 32, zoom, dx, dy), 1.0 / 255,
                        cv::Size(), cv::Scalar::all(127)));
                    cv::Mat out = eye_net.forward();
                    sum += out.ptr<float>()[EYE_OPEN_INDEX];
                }
        return sum / 16;
    }

    static constexpr int EYE_OPEN_INDEX = 1;
    cv::Ptr<cv::FaceDetectorYN> detector;
    cv::Ptr<cv::FaceRecognizerSF> recognizer;
    cv::dnn::Net eye_net;
    cv::VideoCapture camera;
};

/* How alike the eyes in two pictures are, at most 1, allowing for some shift.
 * On a photo the eyes stay the same however it is moved. */
double eyes_alike(const seen &a, const seen &b)
{
    double sum = 0;
    for (int i = 0; i < 2; i++) {
        cv::Mat score;
        double best;
        cv::matchTemplate(a.eye[i], b.eye[i](cv::Rect(10, 16, 28, 16)), score,
                          cv::TM_CCOEFF_NORMED);
        cv::minMaxLoc(score, nullptr, &best);
        sum += best;
    }
    return sum / 2;
}

/* Follows one face until it has blinked. */
class blink {
public:
    void restart()
    {
        open_before = closed = open_after = 0;
        tracking = false;
    }

    bool add(const seen &s)
    {
        if (tracking) {
            /* a swap of one face or photo for another shows as a jump */
            cv::Point2f d = s.middle - last.middle;
            if (s.ms - last.ms > MAX_GAP_MS ||
                std::hypot(d.x, d.y) > 0.25F * s.width ||
                std::fabs(s.width - last.width) > 0.25F * s.width ||
                !(std::fabs(s.shape / shape - 1) < SAME_SHAPE))
                restart();
        }
        if (!tracking) /* compare with the start: a tilt can be gradual */
            shape = s.shape;
        last = s;
        tracking = true;

        double same = open_before > 0 ? eyes_alike(opened, s) : 1;
#ifdef FACE_TEST_VIDEO
        if (getenv("ENC_FACE_TRACE") != nullptr)
            fprintf(stderr, "    state %d same %.2f shape %.2f at %.0f\n", s.state,
                    same, s.shape / shape, s.ms);
#endif
        if (s.state == CLOSED && open_before >= 3 && same < EYE_CHANGED) {
            if (closed == 0 || open_after > 0)
                closed_at = s.ms, closed = 0;
            closed++;
            open_after = 0;
        } else if (s.state == OPEN) {
            if (closed == 0) {
                open_before++;
                opened = s;
            } else {
                if (open_after == 0)
                    opened_at = s.ms;
                open_after++;
            }
        }
        if (closed == 0 || open_after < 2)
            return false;
        double ms = opened_at - closed_at;
        if (closed >= 2 && ms >= MIN_BLINK_MS && ms <= MAX_BLINK_MS)
            return true;
        open_before = open_after; /* too short or too long: try again */
        closed = open_after = 0;
        return false;
    }

private:
    int open_before = 0, closed = 0, open_after = 0;
    double closed_at = 0, opened_at = 0, shape = 1;
    bool tracking = false;
    seen last, opened;
};

int check(watcher &w, const std::vector<cv::Mat> &known)
{
    blink b;
    seen s;
    double start = -1, last_match = 0;
    for (;;) {
        int faces = w.next(s);
        if (start < 0)
            start = s.ms;
        if (s.ms - start > CHECK_MS)
            return FACE_NO_MATCH;
        if (faces != 1 || s.feature.empty()) {
            if (faces > 1 || s.ms - last_match > MAX_GAP_MS)
                b.restart();
            continue;
        }
        double best = -1;
        for (const cv::Mat &k : known)
            best = std::max(best, w.alike(k, s.feature));
        /* written so that a NaN never counts as a match */
        if (!(best >= (s.state == OPEN ? SAME_FACE : SAME_FACE_BLINKING))) {
            b.restart();
            continue;
        }
        last_match = s.ms;
        if (b.add(s))
            return FACE_OK;
    }
}

int enroll(watcher &w)
{
    std::vector<cv::Mat> found;
    seen s;
    double start = -1, last = 0;
    fputs("Look straight at the camera, in good light.\n", stderr);
    while (found.size() < SAMPLES) {
        int faces = w.next(s);
        if (start < 0)
            start = s.ms;
        if (s.ms - start > ENROLL_MS)
            return FACE_NO_MATCH;
        if (faces != 1 || s.state != OPEN ||
            (!found.empty() && s.ms - last < 500))
            continue;
        /* all pictures must be of the same person */
        if (!found.empty() && !(w.alike(found[0], s.feature) >= SAME_FACE)) {
            found.clear();
            continue;
        }
        found.push_back(s.feature);
        last = s.ms;
        fprintf(stderr, "  picture %zu of %d\n", found.size(), SAMPLES);
    }
    /* Try it out now, so that nobody finds out later that it fails for them. */
    fputs("Now a test: keep looking, and blink slowly.\n", stderr);
    int rc = check(w, found);
    if (rc != FACE_OK)
        return rc;
    for (const cv::Mat &f : found)
        if (fwrite(f.ptr<float>(), sizeof(float), FEATURES, stdout) != FEATURES)
            return FACE_BROKEN;
    return fflush(stdout) == 0 ? FACE_OK : FACE_BROKEN;
}

bool read_template(std::vector<cv::Mat> &known)
{
    for (int i = 0; i < SAMPLES; i++) {
        cv::Mat m(1, FEATURES, CV_32F);
        if (fread(m.ptr<float>(), sizeof(float), FEATURES, stdin) != FEATURES ||
            !cv::checkRange(m) || !(cv::norm(m) > 0))
            return false;
        known.push_back(m);
    }
    return fgetc(stdin) == EOF;
}

} // namespace

int main(int argc, char *argv[])
{
    bool enrolling = argc == 2 && strcmp(argv[1], "enroll") == 0;
    if (!enrolling && (argc != 2 || strcmp(argv[1], "check") != 0)) {
        fputs("enc uses this program for face unlock. Start enc instead.\n",
              stderr);
        return FACE_BROKEN;
    }
    try {
        cv::utils::logging::setLogLevel(cv::utils::logging::LOG_LEVEL_SILENT);
        std::vector<cv::Mat> known;
        if (!enrolling && !read_template(known))
            return FACE_BROKEN;
        watcher w;
        return enrolling ? enroll(w) : check(w, known);
    } catch (const problem &p) {
        return p.code;
    } catch (const std::exception &) {
        return FACE_BROKEN;
    }
}
